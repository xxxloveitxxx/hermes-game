"""Tests for triage initialization and validation."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bin.init_triage import init_triage
from bin.validate_triage import validate_triage


def pipeline_finding(finding_id="sha256:" + "a" * 64):
    item = finding(finding_id)
    for key in (
        "verdict",
        "confidence",
        "reason",
        "evidence",
        "business_impact",
        "suggested_action",
        "status",
        "reportable",
    ):
        item.pop(key, None)
    return item


def finding(finding_id="sha256:" + "a" * 64):
    return {
        "finding_id": finding_id,
        "tool": "gitleaks",
        "rule_id": "generic-api-key",
        "rule": "Generic API Key",
        "severity": "high",
        "location": "src/config.py:10",
        "context": "unknown",
        "present_in_head": True,
        "commit": "abc",
        "commit_date": "2026-01-01",
        "masked_value": "AKIA…abc",
        "masked_snippet": 'aws_key = "***"',
        "verdict": "false_positive",
        "confidence": 0.95,
        "reason": "Test fixture",
        "evidence": ["Fake key"],
        "business_impact": "None",
        "suggested_action": "No action",
        "status": "closed",
        "reportable": False,
    }


class InitTriageTests(unittest.TestCase):
    def test_creates_template_and_preserves_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "report.json"
            report_path.write_text(json.dumps({
                "schema_version": "1.1",
                "metadata": {
                    "target_repo": "test/repo",
                    "repo_url": "https://example.test/repo",
                    "repo_visibility": "public",
                    "repo_commit": "abc",
                    "scan_id": "2026-01-01T00:00:00Z",
                    "scan_date": "2026-01-01",
                    "tool_versions": {"gitleaks": "8.30.1"},
                },
                "findings": [pipeline_finding()],
            }), encoding="utf-8")

            triage_path = init_triage(str(report_path), eval_dir=tmp)
            data = json.loads(Path(triage_path).read_text(encoding="utf-8"))
            self.assertEqual(data["schema_version"], "1.1")
            self.assertIsNone(data["findings"][0]["verdict"])
            self.assertFalse(data["findings"][0]["reportable"])
            self.assertEqual(data["metadata"]["scan_date"], "2026-01-01")
            self.assertEqual(data["metadata"]["target_repo"], "test_repo")

            data["findings"][0]["verdict"] = "likely_real"
            data["findings"][0]["reason"] = "Real key"
            Path(triage_path).write_text(json.dumps(data), encoding="utf-8")
            init_triage(str(report_path), eval_dir=tmp)
            updated = json.loads(Path(triage_path).read_text(encoding="utf-8"))
            self.assertEqual(updated["findings"][0]["verdict"], "likely_real")
            self.assertEqual(updated["findings"][0]["reason"], "Real key")


class ValidateTriageTests(unittest.TestCase):
    def write(self, tmp, data):
        path = Path(tmp) / "triage.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_valid_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, {
                "schema_version": "1.1",
                "metadata": {"target_repo": "test"},
                "findings": [finding()],
            })
            self.assertEqual(validate_triage(str(path)), [])

    def test_missing_judgment_field_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            item = finding()
            del item["verdict"]
            path = self.write(tmp, {
                "schema_version": "1.1",
                "metadata": {},
                "findings": [item],
            })
            errors = validate_triage(str(path))
            self.assertTrue(any("verdict" in error for error in errors))

    def test_rejects_raw_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            item = finding()
            item["reason"] = "Leaked AKIAIOSFODNN7EXAMPLE"
            path = self.write(tmp, {
                "schema_version": "1.1",
                "metadata": {},
                "findings": [item],
            })
            errors = validate_triage(str(path))
            self.assertTrue(any("secret" in error.lower() for error in errors))

    def test_ignores_paths_and_action_refs(self):
        with tempfile.TemporaryDirectory() as tmp:
            item = finding()
            item["suggested_action"] = (
                "Review .github/workflows/run_agents.yml and pin actions/checkout@v4."
            )
            path = self.write(tmp, {
                "schema_version": "1.1",
                "metadata": {},
                "findings": [item],
            })
            self.assertEqual(validate_triage(str(path)), [])

    def test_rejects_bad_confidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            item = finding()
            item["confidence"] = 1.5
            path = self.write(tmp, {
                "schema_version": "1.1",
                "metadata": {},
                "findings": [item],
            })
            self.assertTrue(validate_triage(str(path)))

    def test_rejects_duplicate_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, {
                "schema_version": "1.1",
                "metadata": {},
                "findings": [finding(), finding()],
            })
            errors = validate_triage(str(path))
            self.assertTrue(any("duplicate" in error.lower() for error in errors))

    def test_schema_file_parses(self):
        schema = json.loads((ROOT / "triage.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(schema["title"], "triage.json")


if __name__ == "__main__":
    unittest.main()
