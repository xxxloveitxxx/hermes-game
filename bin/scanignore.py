"""Explicit .scanignore suppressions with an audit trail.

Suppressed findings are never deleted: report.py keeps them in the full report
with a `suppressed: <reason>` context and writes out/suppressed.json.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import sys

SCANIGNORE_FILE = ".scanignore"


def _load_rules(path: str, source: str, missing_ok: bool = True) -> list[dict]:
    if not os.path.exists(path):
        if not missing_ok:
            print(f"warning: {path} not found", file=sys.stderr)
        return []
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as error:
        print(f"warning: could not read {path}: {error}", file=sys.stderr)
        return []
    if isinstance(data, dict):
        data = data.get("rules", [])
    if not isinstance(data, list):
        return []
    return [{**rule, "_source": source} for rule in data if isinstance(rule, dict)]


def load_scanignore(repo_root: str) -> list[dict]:
    return _load_rules(os.path.join(repo_root, SCANIGNORE_FILE), SCANIGNORE_FILE)


def load_scanignore_file(path: str) -> list[dict]:
    return _load_rules(path, path, missing_ok=False)


def _normalize(path: str) -> str:
    normalized = path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized.lstrip("/")


def _path_matches(pattern: str, filepath: str) -> bool:
    pattern = _normalize(str(pattern))
    filepath = _normalize(filepath)
    if pattern.endswith("/"):
        return filepath.startswith(pattern)
    if any(char in pattern for char in "*?["):
        return fnmatch.fnmatch(filepath, pattern)
    return filepath == pattern or filepath.startswith(pattern + "/")


def check_suppression(finding, rules: list[dict]) -> dict | None:
    filepath = re.sub(r":\d+$", "", finding.location or "")
    tool = (finding.tool or "").lower()
    title = (finding.title or "").lower()
    for rule in rules:
        path = rule.get("path")
        if path and not _path_matches(path, filepath):
            continue
        rule_tool = rule.get("tool")
        if rule_tool and str(rule_tool).lower() != tool:
            continue
        rule_name = rule.get("rule")
        if rule_name and str(rule_name).lower() not in title:
            continue
        if not any(rule.get(key) for key in ("path", "tool", "rule")):
            continue
        source = "path" if path else "tool+rule"
        return {
            "reason": rule.get("reason", "Explicitly ignored by .scanignore"),
            "rule_source": source,
            "rule_file": rule.get("_source", ""),
        }
    return None


def write_suppressed(records: list[dict], outdir: str) -> None:
    os.makedirs(outdir, exist_ok=True)
    path = os.path.join(outdir, "suppressed.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(records, handle, indent=2)
