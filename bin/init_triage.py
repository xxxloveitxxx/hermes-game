#!/usr/bin/env python3
"""Create or update eval/<repo>/triage.json from out/report.json."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_EVAL = ROOT / "eval"
SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")

BLANK_JUDGMENT = {
    "verdict": None,
    "confidence": None,
    "reason": "",
    "evidence": [],
    "business_impact": "",
    "suggested_action": "",
    "severity_override": None,
    "severity_rationale": "",
    "status": "open",
    "reportable": False,
    "duplicate_of": None,
    "reviewed_at": None,
    "reviewer": None,
}


def safe_name(name: str) -> str:
    return SAFE_NAME_RE.sub("_", (name or "").strip()).strip("._-") or "repo"


def init_triage(report_path: str, target_repo: str = "", eval_dir: str = "") -> str:
    report_file = Path(report_path)
    with report_file.open(encoding="utf-8") as handle:
        report = json.load(handle)

    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError(f"{report_file} has no findings list")
    meta = report.get("metadata") or {}
    name = safe_name(target_repo or meta.get("target_repo") or report_file.parent.name)

    eval_root = Path(eval_dir) if eval_dir else DEFAULT_EVAL
    target_dir = eval_root / name
    target_dir.mkdir(parents=True, exist_ok=True)
    triage_path = target_dir / "triage.json"

    existing: dict = {"schema_version": "1.1", "metadata": {}, "findings": []}
    if triage_path.exists():
        with triage_path.open(encoding="utf-8") as handle:
            existing = json.load(handle)
    existing_map = {
        item["finding_id"]: item
        for item in existing.get("findings", [])
        if isinstance(item, dict) and item.get("finding_id")
    }

    merged: list[dict] = []
    for item in findings:
        finding_id = item.get("finding_id")
        if not finding_id:
            raise ValueError(f"finding missing finding_id: {item!r}")
        old = existing_map.get(finding_id)
        if old:
            merged.append({**item, **{key: value for key, value in old.items() if key not in item}})
        else:
            merged.append({**item, **BLANK_JUDGMENT})

    old_meta = existing.get("metadata") or {}
    existing["schema_version"] = existing.get("schema_version", "1.1")
    existing["metadata"] = {
        **old_meta,
        "target_repo": name,
        "repo_url": meta.get("repo_url", ""),
        "repo_visibility": meta.get("repo_visibility", "unknown"),
        "repo_commit": meta.get("repo_commit", "unknown"),
        "scan_id": meta.get("scan_id", ""),
        "scan_date": meta.get("scan_date", ""),
        "tool_versions": meta.get("tool_versions", {}),
        "labeled_by": old_meta.get("labeled_by", "manual"),
        "labeler": old_meta.get("labeler", ""),
        "labeled_at": old_meta.get("labeled_at", ""),
        "model_name": old_meta.get("model_name"),
        "model_version": old_meta.get("model_version"),
        "prompt_hash": old_meta.get("prompt_hash"),
        "temperature": old_meta.get("temperature"),
        "seed": old_meta.get("seed"),
    }
    existing["findings"] = merged

    with triage_path.open("w", encoding="utf-8") as handle:
        json.dump(existing, handle, indent=2)

    pending = sum(1 for item in merged if item.get("verdict") is None)
    print(f"Initialized/Updated: {triage_path}")
    print(f"Total findings: {len(merged)} | Pending review: {pending}")
    return str(triage_path)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report_json", help="path to out/report.json")
    parser.add_argument("target_repo", nargs="?", default="", help="repo name for eval/<name>/")
    parser.add_argument("--eval-dir", default="", help="label directory (default: <repo>/eval)")
    args = parser.parse_args()
    init_triage(args.report_json, args.target_repo, args.eval_dir)


if __name__ == "__main__":
    main()
