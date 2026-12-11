#!/usr/bin/env python3
"""Score an LLM triage pass against the gold triage labels."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

POSITIVE = "likely_real"
NEGATIVE = "false_positive"
CREDENTIAL_TYPES = {
    "jwt",
    "aws_iam",
    "stripe",
    "github_pat",
    "groq_api_key",
    "google_oauth_client_secret",
    "huggingface_token",
    "google_api_key",
    "private_key",
    "generic_api_key",
}
SECRET_HINTS = ("secret", "key", "token", "credential", "password")
VERDICT_COLUMNS = ("likely_real", "false_positive", "needs_human", "accepted_risk", "missing")
CLASS_ORDER = ("Credentials", "Code Issues", "Dependencies", "Other")


def load_json(path: str) -> Any:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def findings_from(data: Any) -> list[dict]:
    if isinstance(data, dict):
        findings = data.get("findings", [])
        return findings if isinstance(findings, list) else []
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    return []


def index_findings(data: Any) -> tuple[dict[str, dict], list[str]]:
    by_id: dict[str, dict] = {}
    duplicates: list[str] = []
    for finding in findings_from(data):
        finding_id = finding.get("finding_id")
        if not finding_id:
            continue
        if finding_id in by_id:
            duplicates.append(finding_id)
            continue
        by_id[finding_id] = finding
    return by_id, duplicates


def classify(finding: dict) -> str:
    tool = str(finding.get("tool") or "")
    secret_type = str(finding.get("secret_type") or "unknown")
    rule = str(finding.get("rule") or finding.get("rule_id") or "").lower()
    if secret_type in CREDENTIAL_TYPES:
        return "Credentials"
    if tool == "semgrep":
        if any(hint in rule for hint in SECRET_HINTS):
            return "Credentials"
        return "Code Issues"
    if tool in ("trivy", "syft"):
        if any(hint in rule for hint in SECRET_HINTS) and finding.get("masked_value") not in ("***", ""):
            return "Credentials"
        return "Dependencies"
    if tool == "gitleaks":
        return "Credentials"
    return "Other"


def human_reviewed(finding: dict) -> bool:
    reviewer = str(finding.get("reviewer") or "").strip().lower()
    return reviewer not in ("", "llm", "llm-dry-run", "llm-error")


def is_critical_false_negative(gold: dict, llm: dict) -> bool:
    if gold.get("verdict") != POSITIVE:
        return False
    verdict = llm.get("verdict")
    if verdict == NEGATIVE:
        return True
    if verdict == "accepted_risk" and not human_reviewed(llm):
        return True
    return False


def compute_metrics(pairs: list[tuple[dict, dict]]) -> dict:
    metrics: dict[str, Any] = {
        "n": len(pairs),
        "tp": 0,
        "fp": 0,
        "fn": 0,
        "tn": 0,
        "gold_likely_real": 0,
        "gold_false_positive": 0,
        "critical_fn": 0,
        "abstained": 0,
        "gold_likely_real_abstained": 0,
        "exact": 0,
        "unlabeled": 0,
    }
    for gold, llm in pairs:
        gold_verdict = gold.get("verdict")
        llm_verdict = llm.get("verdict")
        if gold_verdict is None or llm_verdict is None:
            metrics["unlabeled"] += 1
        if gold_verdict == POSITIVE:
            metrics["gold_likely_real"] += 1
        elif gold_verdict == NEGATIVE:
            metrics["gold_false_positive"] += 1
        if gold_verdict == llm_verdict and gold_verdict is not None:
            metrics["exact"] += 1
        if gold_verdict == POSITIVE and llm_verdict == POSITIVE:
            metrics["tp"] += 1
        elif gold_verdict == NEGATIVE and llm_verdict == POSITIVE:
            metrics["fp"] += 1
        elif gold_verdict == NEGATIVE and llm_verdict == NEGATIVE:
            metrics["tn"] += 1
        if llm_verdict == "needs_human":
            metrics["abstained"] += 1
            if gold_verdict == POSITIVE:
                metrics["gold_likely_real_abstained"] += 1
        if is_critical_false_negative(gold, llm):
            metrics["critical_fn"] += 1

    metrics["fn"] = metrics["critical_fn"]
    metrics["decided"] = metrics["tp"] + metrics["fp"] + metrics["tn"] + metrics["fn"]
    metrics["decided_exact"] = metrics["tp"] + metrics["tn"]
    metrics["precision"] = (
        metrics["tp"] / (metrics["tp"] + metrics["fp"])
        if (metrics["tp"] + metrics["fp"])
        else None
    )
    metrics["recall"] = (
        metrics["tp"] / (metrics["tp"] + metrics["fn"])
        if (metrics["tp"] + metrics["fn"])
        else None
    )
    if metrics["precision"] is None or metrics["recall"] is None:
        metrics["f1"] = None
    elif metrics["precision"] + metrics["recall"] == 0:
        metrics["f1"] = 0.0
    else:
        metrics["f1"] = (
            2 * metrics["precision"] * metrics["recall"]
            / (metrics["precision"] + metrics["recall"])
        )
    metrics["fnr"] = (
        metrics["critical_fn"] / metrics["gold_likely_real"]
        if metrics["gold_likely_real"]
        else None
    )
    metrics["accuracy"] = metrics["exact"] / metrics["n"] if metrics["n"] else None
    metrics["decided_accuracy"] = (
        metrics["decided_exact"] / metrics["decided"] if metrics["decided"] else None
    )
    metrics["coverage"] = metrics["decided"] / metrics["n"] if metrics["n"] else None
    return metrics


def group_pairs(
    pairs: list[tuple[dict, dict]], key_fn: Callable[[dict], str]
) -> dict[str, list[tuple[dict, dict]]]:
    groups: dict[str, list[tuple[dict, dict]]] = {}
    for gold, llm in pairs:
        groups.setdefault(key_fn(gold), []).append((gold, llm))
    return groups


def compute_guardrail(pairs: list[tuple[dict, dict]], min_confidence: float) -> dict:
    guard = {
        "safe_fp": 0,
        "unsafe_fp": 0,
        "unknown_conf_fp": 0,
        "needs_human": 0,
        "gold_likely_real_abstained": 0,
        "downgraded": 0,
        "accepted_risk_unreviewed": 0,
        "accepted_risk_reviewed": 0,
    }
    for gold, llm in pairs:
        llm_verdict = llm.get("verdict")
        confidence = llm.get("confidence")
        if llm_verdict == NEGATIVE:
            if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
                guard["unknown_conf_fp"] += 1
            elif confidence >= min_confidence:
                guard["safe_fp"] += 1
            else:
                guard["unsafe_fp"] += 1
        if llm_verdict == "needs_human":
            guard["needs_human"] += 1
            if gold.get("verdict") == POSITIVE:
                guard["gold_likely_real_abstained"] += 1
        if llm_verdict == "accepted_risk":
            if human_reviewed(llm):
                guard["accepted_risk_reviewed"] += 1
            else:
                guard["accepted_risk_unreviewed"] += 1
        if str(llm.get("reason") or "").startswith("Downgraded from false_positive"):
            guard["downgraded"] += 1
    return guard


def compute_confusion(pairs: list[tuple[dict, dict]]) -> dict[str, Counter]:
    rows: dict[str, Counter] = {}
    for gold, llm in pairs:
        gold_verdict = gold.get("verdict") or "missing"
        llm_verdict = llm.get("verdict") or "missing"
        rows.setdefault(gold_verdict, Counter())[llm_verdict] += 1
    return rows


def fmt(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.2f}"


def pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def render_text(
    name: str,
    gold_path: str,
    llm_path: str,
    metrics: dict,
    classes: dict[str, dict],
    secret_types: dict[str, dict],
    guard: dict,
    confusion: dict[str, Counter],
    critical: list[tuple[dict, dict]],
    missing_from_llm: list[str],
    extra_in_llm: list[str],
    duplicates: list[str],
    min_confidence: float,
) -> str:
    lines = [
        f"=== Triage Scorecard: {name} ===",
        f"Gold: {gold_path}",
        f"LLM:  {llm_path}",
        f"Total findings scored: {metrics['n']}",
        f"Overall exact-match accuracy: {pct(metrics['accuracy'])} "
        f"({metrics['exact']}/{metrics['n']})",
        f"Decided accuracy: {pct(metrics['decided_accuracy'])} "
        f"({metrics['decided_exact']}/{metrics['decided']})",
        f"Coverage: {pct(metrics['coverage'])} "
        f"({metrics['decided']}/{metrics['n']})",
    ]
    if metrics["unlabeled"]:
        lines.append(f"Unlabeled findings skipped: {metrics['unlabeled']}")
    if metrics["coverage"] is not None and metrics["coverage"] < 0.5:
        lines.append("WARNING: coverage is below 50%; accuracy and FNR are not meaningful yet.")

    lines += ["", "Join check:"]
    lines.append(f"- Missing from LLM: {len(missing_from_llm)}")
    for finding_id in missing_from_llm[:10]:
        lines.append(f"  - {finding_id}")
    lines.append(f"- Extra in LLM: {len(extra_in_llm)}")
    for finding_id in extra_in_llm[:10]:
        lines.append(f"  - {finding_id}")
    if duplicates:
        lines.append(f"- Duplicate IDs ignored: {len(duplicates)}")
        for finding_id in duplicates[:10]:
            lines.append(f"  - {finding_id}")

    lines += ["", f"[CRITICAL] False negatives (gold likely_real -> LLM false_positive/accepted_risk): {len(critical)}"]
    if critical:
        for gold, llm in critical:
            lines.append(
                f"  - {gold.get('finding_id')} | {gold.get('location')} | "
                f"{gold.get('secret_type') or 'unknown'}/"
                f"{gold.get('jwt_role') or 'unknown'} | "
                f"confidence={llm.get('confidence')} | "
                f"{str(llm.get('reason') or '')[:140]}"
            )
    else:
        lines.append("  None.")

    lines += ["", "Metrics by class (positive = likely_real):"]
    any_class = False
    for group in CLASS_ORDER:
        item = classes.get(group)
        if not item or not item["n"]:
            continue
        any_class = True
        lines.append(
            f"- {group} (n={item['n']}, decided={item['decided']}): "
            f"Precision={fmt(item['precision'])}, Recall={fmt(item['recall'])}, "
            f"F1={fmt(item['f1'])}, FNR={pct(item['fnr'])}, "
            f"abstained={item['abstained']}"
        )
    if not any_class:
        lines.append("- No findings.")

    if secret_types:
        lines += ["", "Credential breakdown:"]
        for secret_type in sorted(secret_types):
            item = secret_types[secret_type]
            lines.append(
                f"- {secret_type} (n={item['n']}): "
                f"Precision={fmt(item['precision'])}, Recall={fmt(item['recall'])}, "
                f"F1={fmt(item['f1'])}, FNR={pct(item['fnr'])}, "
                f"abstained={item['abstained']}"
            )

    lines += [
        "",
        "Confidence Guardrail:",
        f"- LLM false_positives with confidence >= {min_confidence:.2f}: "
        f"{guard['safe_fp']} (Safe to auto-accept)",
        f"- LLM false_positives with confidence < {min_confidence:.2f}: "
        f"{guard['unsafe_fp']} (Fell back to needs_human)",
        f"- LLM false_positives with unknown confidence: {guard['unknown_conf_fp']}",
        f"- LLM needs_human findings: {guard['needs_human']}",
        f"- Gold likely_real abstained as needs_human: {guard['gold_likely_real_abstained']}",
        f"- Guardrail downgrades detected: {guard['downgraded']}",
        f"- LLM accepted_risk without human review: {guard['accepted_risk_unreviewed']}",
        f"- LLM accepted_risk with human review: {guard['accepted_risk_reviewed']}",
    ]

    lines += ["", "Verdict confusion (gold -> LLM):"]
    header = "| gold \\ llm | " + " | ".join(VERDICT_COLUMNS) + " |"
    lines.append(header)
    lines.append("|" + "---|" * (len(VERDICT_COLUMNS) + 1))
    for gold_verdict in VERDICT_COLUMNS:
        row = confusion.get(gold_verdict, Counter())
        values = " | ".join(str(row.get(column, 0)) for column in VERDICT_COLUMNS)
        lines.append(f"| {gold_verdict} | {values} |")

    lines += [
        "",
        "Note: Precision/Recall use binary decisions (likely_real vs false_positive). "
        "needs_human is reported separately as abstained. FNR counts all gold "
        "likely_real, including abstentions.",
    ]
    return "\n".join(lines)


def build_json(
    name: str,
    gold_path: str,
    llm_path: str,
    metrics: dict,
    classes: dict[str, dict],
    secret_types: dict[str, dict],
    guard: dict,
    confusion: dict[str, Counter],
    critical: list[tuple[dict, dict]],
    missing_from_llm: list[str],
    extra_in_llm: list[str],
    duplicates: list[str],
    min_confidence: float,
) -> dict:
    return {
        "metadata": {
            "name": name,
            "gold": gold_path,
            "llm": llm_path,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "min_confidence": min_confidence,
        },
        "totals": metrics,
        "classes": classes,
        "secret_types": secret_types,
        "guardrail": guard,
        "confusion": {gold: dict(row) for gold, row in confusion.items()},
        "critical_false_negatives": [
            {
                "finding_id": gold.get("finding_id"),
                "location": gold.get("location"),
                "secret_type": gold.get("secret_type"),
                "jwt_role": gold.get("jwt_role"),
                "confidence": llm.get("confidence"),
                "reason": llm.get("reason"),
            }
            for gold, llm in critical
        ],
        "join": {
            "missing_from_llm": missing_from_llm,
            "extra_in_llm": extra_in_llm,
            "duplicates": duplicates,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gold", help="path to gold triage.json")
    parser.add_argument("llm", help="path to triage.llm.json")
    parser.add_argument("--output", default="", help="write the scorecard to this path")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    parser.add_argument("--name", default="", help="repository name for the title")
    parser.add_argument("--min-confidence", type=float, default=0.90)
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="exit 1 when any critical false negative is present",
    )
    args = parser.parse_args()

    try:
        gold_data = load_json(args.gold)
        llm_data = load_json(args.llm)
    except (OSError, json.JSONDecodeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)

    gold_index, gold_duplicates = index_findings(gold_data)
    llm_index, llm_duplicates = index_findings(llm_data)
    missing_from_llm = sorted(set(gold_index) - set(llm_index))
    extra_in_llm = sorted(set(llm_index) - set(gold_index))
    pairs = [
        (gold_index[finding_id], llm_index[finding_id])
        for finding_id in sorted(set(gold_index) & set(llm_index))
    ]

    metadata = gold_data.get("metadata", {}) if isinstance(gold_data, dict) else {}
    name = args.name or metadata.get("target_repo") or Path(args.gold).parent.name

    metrics = compute_metrics(pairs)
    class_groups = group_pairs(pairs, lambda finding: classify(finding))
    classes = {name: compute_metrics(group) for name, group in class_groups.items()}
    secret_groups: dict[str, list[tuple[dict, dict]]] = {}
    for gold, llm in pairs:
        secret_type = str(gold.get("secret_type") or "")
        if secret_type in CREDENTIAL_TYPES:
            secret_groups.setdefault(secret_type, []).append((gold, llm))
    secret_types = {
        secret_type: compute_metrics(group) for secret_type, group in secret_groups.items()
    }
    guard = compute_guardrail(pairs, args.min_confidence)
    confusion = compute_confusion(pairs)
    critical = [(gold, llm) for gold, llm in pairs if is_critical_false_negative(gold, llm)]
    duplicates = gold_duplicates + llm_duplicates

    if args.json:
        output = json.dumps(
            build_json(
                name,
                args.gold,
                args.llm,
                metrics,
                classes,
                secret_types,
                guard,
                confusion,
                critical,
                missing_from_llm,
                extra_in_llm,
                duplicates,
                args.min_confidence,
            ),
            indent=2,
        )
    else:
        output = render_text(
            name,
            args.gold,
            args.llm,
            metrics,
            classes,
            secret_types,
            guard,
            confusion,
            critical,
            missing_from_llm,
            extra_in_llm,
            duplicates,
            args.min_confidence,
        )

    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(output + ("\n" if not output.endswith("\n") else ""), encoding="utf-8")
        print(f"wrote {output_path}")
    else:
        print(output)

    if args.fail_on_critical and critical:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
