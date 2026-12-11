#!/usr/bin/env python3
"""Merge Semgrep, Trivy and Gitleaks results into a ranked Markdown report."""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone

# Make sibling modules importable when run as a script or loaded by tests.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from classifier import classify_path
from masking import compute_finding_id, mask_snippet, mask_value
from scanignore import (
    check_suppression,
    load_scanignore,
    load_scanignore_file,
    write_suppressed,
)

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {severity: index for index, severity in enumerate(SEVERITIES)}
CONTEXT_PRIORITY = {
    "unknown": 0,
    "likely_real": 1,
    "needs_human": 2,
    "likely_test": 3,
    "likely_vendor": 4,
    "likely_docs": 5,
}

FREE_NOTE = (
    "_This is a preliminary scan. The full finding list, business-impact "
    "prioritization, and verified remediation steps are included in the "
    "comprehensive paid engagement._"
)


@dataclass
class Finding:
    tool: str
    title: str
    severity: str
    location: str = ""
    description: str = ""
    remediation: str = ""
    reference: str = ""
    context: str = "unknown"
    rule_id: str = ""
    snippet: str = ""
    secret: str = ""
    commit: str = ""
    commit_date: str = ""
    present_in_head: bool = True


def normalize_severity(value: str) -> str:
    severity = (value or "").strip().lower()
    if severity in SEV_RANK:
        return severity
    return {
        "error": "high",
        "warning": "medium",
        "moderate": "medium",
        "note": "low",
        "informational": "low",
    }.get(severity, "medium")


def load_json(path: str):
    if not os.path.exists(path):
        print(f"warning: {path} not found; skipping", file=sys.stderr)
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (json.JSONDecodeError, OSError) as error:
        print(f"warning: could not read {path}: {error}; skipping", file=sys.stderr)
        return None


def load_semgrep(path: str) -> list[Finding]:
    data = load_json(path)
    findings: list[Finding] = []
    if not isinstance(data, dict):
        return findings
    for result in data.get("results", []):
        extra = result.get("extra", {})
        metadata = extra.get("metadata", {})
        references = metadata.get("references") or []
        start = result.get("start", {})
        check_id = result.get("check_id") or "semgrep rule"
        findings.append(
            Finding(
                tool="semgrep",
                title=check_id.split(".")[-1],
                severity=normalize_severity(extra.get("severity")),
                location=f'{result.get("path", "")}:{start.get("line", "")}',
                description=(extra.get("message") or "").strip(),
                remediation=(metadata.get("fix") or "Review the rule guidance and apply a code fix.").strip(),
                reference=references[0] if references else "",
                rule_id=check_id,
                snippet=(extra.get("lines") or "").strip(),
            )
        )
    return findings


def load_trivy(path: str) -> list[Finding]:
    data = load_json(path)
    findings: list[Finding] = []
    if not isinstance(data, dict):
        return findings
    for result in data.get("Results", []):
        target = result.get("Target", "")
        for vuln in result.get("Vulnerabilities") or []:
            package = vuln.get("PkgName", "package")
            fixed = vuln.get("FixedVersion")
            findings.append(
                Finding(
                    tool="trivy",
                    title=f'{vuln.get("VulnerabilityID", "CVE")} in {package}',
                    severity=normalize_severity(vuln.get("Severity")),
                    location=target,
                    description=(vuln.get("Title") or vuln.get("Description") or "").strip()[:400],
                    remediation=f"Upgrade {package} to {fixed}." if fixed else "No fixed version listed; mitigate or replace the package.",
                    reference=vuln.get("PrimaryURL", ""),
                    rule_id=vuln.get("VulnerabilityID", ""),
                )
            )
        for secret in result.get("Secrets") or []:
            findings.append(
                Finding(
                    tool="trivy",
                    title=secret.get("Title") or secret.get("RuleID", "secret"),
                    severity=normalize_severity(secret.get("Severity")),
                    location=f'{target}:{secret.get("StartLine", "")}',
                    description="Hardcoded secret detected.",
                    remediation="Rotate the credential and move it to a secrets manager.",
                    rule_id=secret.get("RuleID", ""),
                    snippet=secret.get("Match", ""),
                    secret=secret.get("Match", ""),
                )
            )
        for misconfig in result.get("Misconfigurations") or []:
            cause = misconfig.get("CauseMetadata") or {}
            references = misconfig.get("References") or []
            findings.append(
                Finding(
                    tool="trivy",
                    title=misconfig.get("Title") or misconfig.get("ID", "misconfiguration"),
                    severity=normalize_severity(misconfig.get("Severity")),
                    location=f'{target}:{cause.get("StartLine", "")}',
                    description=(misconfig.get("Description") or "").strip()[:400],
                    remediation=(misconfig.get("Resolution") or "").strip(),
                    reference=references[0] if references else "",
                    rule_id=misconfig.get("ID", ""),
                    snippet="\n".join(
                        str(line.get("Content", ""))
                        for line in ((cause.get("Code") or {}).get("Lines") or [])
                    ),
                )
            )
    return findings


def _git_head(root: str) -> str:
    if not root:
        return ""
    result = subprocess.run(
        ["git", "-C", root, "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def _git_remote(root: str) -> str:
    if not root:
        return ""
    result = subprocess.run(
        ["git", "-C", root, "remote", "get-url", "origin"],
        capture_output=True,
        text=True,
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def _file_in_head(root: str, path: str) -> bool:
    if not root or not path:
        return False
    result = subprocess.run(
        ["git", "-C", root, "cat-file", "-e", f"HEAD:{path}"],
        capture_output=True,
    )
    return result.returncode == 0


def load_gitleaks(path: str, target_root: str = "") -> list[Finding]:
    data = load_json(path)
    findings: list[Finding] = []
    if isinstance(data, dict):
        data = data.get("findings", [])
    if not isinstance(data, list):
        return findings
    head = _git_head(target_root)
    for item in data:
        commit = item.get("Commit", "")
        present = True
        if commit and head and commit != head:
            present = _file_in_head(target_root, item.get("File", ""))
        findings.append(
            Finding(
                tool="gitleaks",
                title=item.get("Description") or item.get("RuleID", "secret"),
                severity="high",
                location=f'{item.get("File", "")}:{item.get("StartLine", "")}',
                description="Credential committed to the repository.",
                remediation="Rotate the credential, purge it from git history, and add a pre-commit hook.",
                rule_id=item.get("RuleID", ""),
                snippet=item.get("Match", ""),
                secret=item.get("Secret", ""),
                commit=commit,
                commit_date=item.get("Date", ""),
                present_in_head=present,
            )
        )
    return findings


SECRET_HINTS = ("secret", "key", "credential", "token", "password")


def _looks_like_secret(finding: Finding) -> bool:
    title = finding.title.lower()
    return any(hint in title for hint in SECRET_HINTS)


def dedupe(findings: list[Finding]) -> list[Finding]:
    # Different tools report the same secret; keep one finding per location,
    # retaining the highest severity.
    merged: dict[tuple[str, ...], Finding] = {}
    for finding in findings:
        key = ("secret", finding.location) if _looks_like_secret(finding) else (
            finding.tool,
            finding.title,
            finding.location,
        )
        existing = merged.get(key)
        if existing is None or SEV_RANK[finding.severity] < SEV_RANK[existing.severity]:
            merged[key] = finding
    return list(merged.values())


def strip_prefix(findings: list[Finding], prefix: str) -> list[Finding]:
    if not prefix:
        return findings
    prefix = prefix.rstrip("/") + "/"
    for finding in findings:
        if finding.location.startswith(prefix):
            finding.location = finding.location[len(prefix):]
    return findings


def apply_context(
    findings: list[Finding], scan_root: str, global_scanignore: str = ""
) -> list[dict]:
    rules = load_scanignore(scan_root)
    if global_scanignore:
        rules += load_scanignore_file(global_scanignore)
    suppressed: list[dict] = []
    for finding in findings:
        filepath = re.sub(r":\d+$", "", finding.location)
        finding.context = classify_path(filepath)
        suppression = check_suppression(finding, rules)
        if suppression:
            finding.context = f"suppressed: {suppression['reason']}"
            suppressed.append({
                "location": finding.location,
                "tool": finding.tool,
                "finding": finding.title,
                "reason": suppression["reason"],
                "rule_source": suppression.get("rule_source", ""),
                "rule_file": suppression.get("rule_file", ""),
                "classified_as": classify_path(filepath),
            })
    return suppressed


def sort_key(finding: Finding) -> tuple:
    context = finding.context.split(":", 1)[0]
    context_priority = 6 if context == "suppressed" else CONTEXT_PRIORITY.get(context, 0)
    return (SEV_RANK[finding.severity], context_priority, finding.tool, finding.title)


def _split_location(location: str) -> tuple[str, int]:
    match = re.match(r"^(.*?):(\d+)$", location or "")
    if match:
        return match.group(1), int(match.group(2))
    return (location or ""), 0


def _parse_versions(text: str) -> dict[str, str]:
    versions: dict[str, str] = {}
    for line in (text or "").splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            versions[key.strip()] = value.strip()
    return versions


def build_report_json(
    findings: list[Finding],
    target: str,
    repo_root: str,
    versions_text: str,
    scan_id: str,
) -> dict:
    head = _git_head(repo_root)
    metadata = {
        "schema_version": "1.1",
        "target_repo": target,
        "repo_url": _git_remote(repo_root),
        "repo_visibility": os.environ.get("REPO_VISIBILITY", "unknown"),
        "repo_commit": head or "unknown",
        "scan_id": scan_id,
        "scan_date": scan_id[:10],
        "tool_versions": _parse_versions(versions_text),
    }
    items: list[dict] = []
    seen: dict[tuple[str, str, str, int], int] = {}
    root_prefix = (repo_root.rstrip("/") + "/") if repo_root else ""
    for finding in findings:
        path, line = _split_location(finding.location)
        path = path.replace("\\", "/")
        if root_prefix and path.startswith(root_prefix):
            path = path[len(root_prefix):]
        masked_value = mask_value(finding.secret)
        masked_snippet = mask_snippet(finding.snippet, finding.secret) or "No snippet available"
        base = (finding.tool, finding.rule_id or finding.title, path, line)
        ordinal = seen.get(base, 0)
        seen[base] = ordinal + 1
        finding_id = compute_finding_id(
            finding.tool,
            finding.title,
            finding.rule_id,
            path,
            line,
            masked_value,
            ordinal,
        )
        items.append({
            "finding_id": finding_id,
            "tool": finding.tool,
            "rule_id": finding.rule_id,
            "rule": finding.title,
            "severity": finding.severity,
            "location": f"{path}:{line}",
            "context": finding.context,
            "present_in_head": finding.present_in_head,
            "commit": finding.commit or head or "unknown",
            "commit_date": finding.commit_date or (scan_id[:10] if head else "unknown"),
            "masked_value": masked_value,
            "masked_snippet": masked_snippet,
        })

    def item_key(item: dict) -> tuple:
        context = item["context"].split(":", 1)[0]
        context_rank = 6 if context == "suppressed" else CONTEXT_PRIORITY.get(context, 0)
        return (context_rank, SEV_RANK.get(item["severity"], 99), item["tool"], item["rule"])

    items.sort(key=item_key)
    return {"schema_version": "1.1", "metadata": metadata, "findings": items}


def read_versions(path: str) -> str:
    if not os.path.exists(path):
        return ""
    with open(path, encoding="utf-8") as handle:
        return handle.read().strip()


def _finding_lines(index: int, finding: Finding, include_fix: bool) -> list[str]:
    lines = [
        f"### {index}. {finding.title}",
        "",
        f"- **Severity:** {finding.severity.capitalize()}",
        f"- **Tool:** {finding.tool}",
        f"- **Location:** `{finding.location}`",
        f"- **Context:** {finding.context}",
    ]
    if finding.description:
        lines.append(f"- **What it is:** {finding.description}")
    if include_fix and finding.remediation:
        lines.append(f"- **Fix:** {finding.remediation}")
    if finding.reference:
        lines.append(f"- **Reference:** {finding.reference}")
    lines.append("")
    return lines


def render(
    findings: list[Finding],
    target: str,
    client: str,
    top_n: int,
    versions: str,
    free: bool = False,
) -> str:
    counts = {severity: 0 for severity in SEVERITIES}
    context_counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] += 1
        base_context = finding.context.split(":", 1)[0]
        context_counts[base_context] = context_counts.get(base_context, 0) + 1
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    lines = [
        f"# Security Audit — {client or target}",
        "",
        f"**Target:** `{target}`  ",
        f"**Date:** {today}  ",
        f"**Findings:** {len(findings)}",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for severity in SEVERITIES:
        if counts[severity]:
            lines.append(f"| {severity.capitalize()} | {counts[severity]} |")

    if context_counts:
        lines += ["", "| Context | Count |", "|---|---|"]
        for context in ["unknown", "likely_test", "likely_vendor", "likely_docs", "suppressed"]:
            if context_counts.get(context):
                lines.append(f"| {context} | {context_counts[context]} |")

    priority = [finding for finding in findings if not finding.context.startswith("suppressed")]
    if free:
        priority = [finding for finding in priority if finding.context == "unknown"]
    if priority:
        lines += ["", f"## Fix these {min(top_n, len(priority))} first", ""]
        lines += [
            "| # | Severity | Context | Finding | Location | Tool |",
            "|---|---|---|---|---|---|",
        ]
        for index, finding in enumerate(priority[:top_n], start=1):
            lines.append(
                f"| {index} | {finding.severity.capitalize()} | {finding.context} "
                f"| {finding.title} | `{finding.location}` | {finding.tool} |"
            )
    else:
        lines += ["", "## Findings", ""]
        if free and findings:
            lines.append("No unclassified findings were produced.")
        else:
            lines.append("No findings were produced. Confirm the target was scanned.")

    if free:
        shown = priority[:top_n]
        lines += ["", "## Findings preview", ""]
        if shown:
            for index, finding in enumerate(shown, start=1):
                lines += _finding_lines(index, finding, include_fix=False)
        else:
            lines += ["No unclassified findings were produced.", ""]
        hidden = len(priority) - len(shown)
        if hidden > 0:
            lines += [f"_{hidden} more unclassified finding(s) are not shown._", ""]
        classified = len(findings) - len(priority)
        if classified > 0:
            lines += [
                f"_{classified} finding(s) were classified as test/vendor/docs or "
                "suppressed and are in the full report._",
                "",
            ]
        if findings:
            lines += [FREE_NOTE, ""]
    else:
        lines += ["", "## All findings", ""]
        for index, finding in enumerate(findings, start=1):
            lines += _finding_lines(index, finding, include_fix=True)

    lines += ["## Appendix", ""]
    if versions:
        lines += ["```", versions, "```", ""]
    lines += [
        "Generated by the security-audit-kit prototype. Findings are point-in-time and "
        "should be validated before remediation. This is not a substitute for a formal "
        "penetration test.",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="out", help="directory containing tool output")
    parser.add_argument("--target", default=".", help="scanned target for the report header")
    parser.add_argument("--client", default="", help="client name for the report title")
    parser.add_argument("--top", type=int, default=5, help="number of priority findings")
    parser.add_argument("--scan-root", default=".", help="repo root containing .scanignore")
    parser.add_argument(
        "--global-scanignore",
        default="",
        help="extra .scanignore-style rules for third-party scans",
    )
    parser.add_argument(
        "--strip-prefix",
        default="",
        help="remove this path prefix from finding locations",
    )
    parser.add_argument(
        "--free",
        "--preview",
        action="store_true",
        help="show only the top findings and omit fix guidance",
    )
    parser.add_argument(
        "--fail-on",
        choices=["none", *SEVERITIES],
        default="none",
        help="exit non-zero if any finding is at or above this severity",
    )
    args = parser.parse_args()

    findings = (
        load_semgrep(os.path.join(args.out, "semgrep.json"))
        + load_trivy(os.path.join(args.out, "trivy.json"))
        + load_gitleaks(
            os.path.join(args.out, "gitleaks.json"),
            target_root=args.strip_prefix or args.scan_root,
        )
    )
    findings = strip_prefix(findings, args.strip_prefix)
    findings = dedupe(findings)
    suppressed = apply_context(findings, args.scan_root, args.global_scanignore)
    findings.sort(key=sort_key)
    write_suppressed(suppressed, args.out)

    versions = read_versions(os.path.join(args.out, "versions.txt"))
    scan_id = datetime.now(timezone.utc).isoformat()
    report_json = build_report_json(
        findings,
        args.target,
        args.strip_prefix or args.scan_root,
        versions,
        scan_id,
    )
    report_json_path = os.path.join(args.out, "report.json")
    with open(report_json_path, "w", encoding="utf-8") as handle:
        json.dump(report_json, handle, indent=2)
    print(f"wrote {report_json_path} ({len(report_json['findings'])} findings)")
    report = render(findings, args.target, args.client, args.top, versions, free=args.free)
    report_path = os.path.join(args.out, "report.md")
    with open(report_path, "w", encoding="utf-8") as handle:
        handle.write(report)
    print(f"wrote {report_path} ({len(findings)} findings, {len(suppressed)} suppressed)")

    if args.fail_on != "none":
        threshold = SEV_RANK[args.fail_on]
        blocking = [
            finding
            for finding in findings
            if SEV_RANK[finding.severity] <= threshold
            and not finding.context.startswith("suppressed")
        ]
        if blocking:
            print(
                f"FAIL: {len(blocking)} finding(s) at or above {args.fail_on}",
                file=sys.stderr,
            )
            raise SystemExit(1)


if __name__ == "__main__":
    main()
