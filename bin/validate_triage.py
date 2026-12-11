#!/usr/bin/env python3
"""Validate triage.json without external dependencies."""
from __future__ import annotations

import argparse
import json
import math
import re
import sys

SCHEMA_VERSION = "1.1"
REQUIRED_PIPELINE = [
    "finding_id",
    "tool",
    "rule_id",
    "rule",
    "severity",
    "location",
    "context",
    "present_in_head",
    "commit",
    "commit_date",
    "masked_value",
    "masked_snippet",
]
REQUIRED_JUDGMENT = [
    "verdict",
    "confidence",
    "reason",
    "evidence",
    "business_impact",
    "suggested_action",
    "status",
    "reportable",
]
VALID_VERDICTS = {"likely_real", "false_positive", "needs_human", "accepted_risk", None}
VALID_STATUSES = {
    "open",
    "fixed",
    "retest_passed",
    "retest_failed",
    "accepted_risk",
    "closed",
    None,
}
FINDING_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
HIGH_ENTROPY_RE = re.compile(r"[A-Za-z0-9_\-+/=.]{20,}")
SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{16,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def contains_secret(text: str) -> bool:
    text = text or ""
    for pattern in SECRET_PATTERNS:
        if pattern.search(text):
            return True
    for token in HIGH_ENTROPY_RE.findall(text):
        if "***" in token or "…" in token or token.startswith("sha256:"):
            continue
        if token.startswith(("http://", "https://", "actions/", "github.com/")):
            continue
        if token.startswith(".") and "/" in token:
            continue
        if "/" in token and token.endswith(
            (".yml", ".yaml", ".json", ".py", ".js", ".ts", ".md", ".txt", ".env", ".toml", ".lock")
        ):
            continue
        if shannon_entropy(token) >= 4.0:
            return True
    return False


def validate_triage(path: str) -> list[str]:
    errors: list[str] = []
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as error:
        return [f"cannot read {path}: {error}"]

    if data.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"invalid or missing schema_version (expected {SCHEMA_VERSION})")
    if not isinstance(data.get("metadata"), dict):
        errors.append("metadata must be an object")
    findings = data.get("findings")
    if not isinstance(findings, list):
        return errors + ["findings must be a list"]

    seen: set[str] = set()
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            errors.append(f"[{index}] finding must be an object")
            continue
        fid = finding.get("finding_id", f"index_{index}")
        for field in REQUIRED_PIPELINE:
            if field not in finding:
                errors.append(f"[{fid}] missing pipeline field: {field}")
        for field in REQUIRED_JUDGMENT:
            if field not in finding:
                errors.append(f"[{fid}] missing judgment field: {field}")
        if finding.get("verdict") not in VALID_VERDICTS:
            errors.append(f"[{fid}] invalid verdict: {finding.get('verdict')!r}")
        if finding.get("status") not in VALID_STATUSES:
            errors.append(f"[{fid}] invalid status: {finding.get('status')!r}")

        confidence = finding.get("confidence")
        if confidence is not None:
            if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
                errors.append(f"[{fid}] confidence must be a number or null")
            elif not 0 <= confidence <= 1:
                errors.append(f"[{fid}] confidence must be between 0 and 1")

        evidence = finding.get("evidence")
        if not isinstance(evidence, list) or not all(isinstance(item, str) for item in evidence):
            errors.append(f"[{fid}] evidence must be a list of strings")
        if not isinstance(finding.get("reportable"), bool):
            errors.append(f"[{fid}] reportable must be a boolean")
        if not isinstance(finding.get("present_in_head"), bool):
            errors.append(f"[{fid}] present_in_head must be a boolean")

        finding_id = finding.get("finding_id", "")
        if not FINDING_ID_RE.fullmatch(str(finding_id)):
            errors.append(f"[{fid}] finding_id must match sha256:<64 hex>")
        if finding_id in seen:
            errors.append(f"[{fid}] duplicate finding_id")
        seen.add(finding_id)

        for field in (
            "reason",
            "business_impact",
            "suggested_action",
            "masked_value",
            "masked_snippet",
        ):
            value = finding.get(field)
            if isinstance(value, str) and contains_secret(value):
                errors.append(f"[{fid}] potential raw secret in {field}")
    return errors


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("triage_json", help="path to triage.json")
    args = parser.parse_args()
    errors = validate_triage(args.triage_json)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        raise SystemExit(1)
    print("triage.json is valid")


if __name__ == "__main__":
    main()
