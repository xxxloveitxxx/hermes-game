"""Tests for bin/score_triage.py."""
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCORE = ROOT / "bin" / "score_triage.py"

spec = importlib.util.spec_from_file_location("score_triage", SCORE)
score = importlib.util.module_from_spec(spec)
sys.modules["score_triage"] = score
spec.loader.exec_module(score)


def finding(fid, tool="gitleaks", verdict="likely_real", confidence=0.9, **kwargs):
    item = {
        "finding_id": "sha256:" + fid * 64,
        "tool": tool,
        "rule": kwargs.pop("rule", "rule"),
        "location": kwargs.pop("location", "file.py:1"),
        "verdict": verdict,
        "confidence": confidence,
        "secret_type": kwargs.pop("secret_type", "none"),
        "jwt_role": kwargs.pop("jwt_role", "unknown"),
        "reviewer": kwargs.pop("reviewer", "llm"),
        "reason": kwargs.pop("reason", ""),
        "masked_value": kwargs.pop("masked_value", "***"),
    }
    item.update(kwargs)
    return item


class MetricTests(unittest.TestCase):
    def test_critical_false_negatives_and_abstentions(self):
        pairs = [
            (finding("a", verdict="likely_real"), finding("a", verdict="false_positive")),
            (finding("b", verdict="likely_real"), finding("b", verdict="accepted_risk")),
            (finding("c", verdict="likely_real"), finding("c", verdict="accepted_risk", reviewer="alice")),
            (finding("d", verdict="likely_real"), finding("d", verdict="needs_human")),
            (finding("e", verdict="false_positive"), finding("e", verdict="likely_real")),
        ]
        metrics = score.compute_metrics(pairs)
        self.assertEqual(metrics["critical_fn"], 2)
        self.assertEqual(metrics["fn"], 2)
        self.assertEqual(metrics["fp"], 1)
        self.assertEqual(metrics["abstained"], 1)
        self.assertEqual(metrics["gold_likely_real_abstained"], 1)
        self.assertEqual(metrics["gold_likely_real"], 4)
        self.assertAlmostEqual(metrics["fnr"], 0.5)
        self.assertEqual(metrics["precision"], 0.0)
        self.assertEqual(metrics["recall"], 0.0)

    def test_precision_recall_f1_and_coverage(self):
        pairs = [
            (finding("a", verdict="likely_real"), finding("a", verdict="likely_real")),
            (finding("b", verdict="false_positive"), finding("b", verdict="likely_real")),
            (finding("c", verdict="likely_real"), finding("c", verdict="false_positive")),
            (finding("d", verdict="false_positive"), finding("d", verdict="false_positive")),
            (finding("e", verdict="likely_real"), finding("e", verdict="needs_human")),
        ]
        metrics = score.compute_metrics(pairs)
        self.assertEqual(metrics["tp"], 1)
        self.assertEqual(metrics["fp"], 1)
        self.assertEqual(metrics["fn"], 1)
        self.assertEqual(metrics["tn"], 1)
        self.assertAlmostEqual(metrics["precision"], 0.5)
        self.assertAlmostEqual(metrics["recall"], 0.5)
        self.assertAlmostEqual(metrics["f1"], 0.5)
        self.assertAlmostEqual(metrics["fnr"], 1 / 3)
        self.assertAlmostEqual(metrics["accuracy"], 0.4)
        self.assertAlmostEqual(metrics["decided_accuracy"], 0.5)
        self.assertAlmostEqual(metrics["coverage"], 0.8)
        self.assertEqual(metrics["abstained"], 1)

    def test_empty_denominators_are_none(self):
        pairs = [
            (finding("a", verdict="false_positive"), finding("a", verdict="false_positive")),
        ]
        metrics = score.compute_metrics(pairs)
        self.assertIsNone(metrics["precision"])
        self.assertIsNone(metrics["recall"])
        self.assertIsNone(metrics["f1"])
        self.assertIsNone(metrics["fnr"])
        self.assertEqual(metrics["accuracy"], 1.0)


class ClassifyTests(unittest.TestCase):
    def test_groups(self):
        self.assertEqual(score.classify(finding("a", tool="gitleaks", secret_type="jwt")), "Credentials")
        self.assertEqual(score.classify(finding("a", tool="semgrep", secret_type="none")), "Code Issues")
        self.assertEqual(score.classify(finding("a", tool="trivy", secret_type="none", rule="CVE-2026-1")), "Dependencies")
        self.assertEqual(score.classify(finding("a", tool="semgrep", secret_type="generic_api_key")), "Credentials")
        self.assertEqual(
            score.classify(finding("a", tool="semgrep", secret_type="unknown", rule="detected-generic-api-key")),
            "Credentials",
        )
        self.assertEqual(
            score.classify(finding("a", tool="gitleaks", secret_type="unknown")),
            "Credentials",
        )
        self.assertEqual(
            score.classify(
                finding(
                    "a",
                    tool="trivy",
                    secret_type="unknown",
                    rule="AWS Access Key",
                    masked_value="AKIA***",
                )
            ),
            "Credentials",
        )


class GuardrailTests(unittest.TestCase):
    def test_guardrail_counts(self):
        pairs = [
            (finding("a", verdict="likely_real"), finding("a", verdict="false_positive", confidence=0.95)),
            (finding("b", verdict="likely_real"), finding("b", verdict="false_positive", confidence=0.5)),
            (finding("c", verdict="likely_real"), finding("c", verdict="false_positive", confidence=None)),
            (finding("d", verdict="likely_real"), finding("d", verdict="needs_human", confidence=0.0)),
            (finding("e", verdict="likely_real"), finding("e", verdict="accepted_risk")),
            (
                finding("f", verdict="likely_real"),
                finding("f", verdict="needs_human", reason="Downgraded from false_positive: confidence 0.50 < 0.90."),
            ),
        ]
        guard = score.compute_guardrail(pairs, 0.90)
        self.assertEqual(guard["safe_fp"], 1)
        self.assertEqual(guard["unsafe_fp"], 1)
        self.assertEqual(guard["unknown_conf_fp"], 1)
        self.assertEqual(guard["needs_human"], 2)
        self.assertEqual(guard["gold_likely_real_abstained"], 2)
        self.assertEqual(guard["downgraded"], 1)
        self.assertEqual(guard["accepted_risk_unreviewed"], 1)


class CliTests(unittest.TestCase):
    def write_pair(self, tmp, gold_findings, llm_findings):
        gold = Path(tmp) / "triage.json"
        llm = Path(tmp) / "triage.llm.json"
        gold.write_text(json.dumps({"findings": gold_findings}), encoding="utf-8")
        llm.write_text(json.dumps({"findings": llm_findings}), encoding="utf-8")
        return gold, llm

    def run_score(self, gold, llm, *args):
        return subprocess.run(
            [sys.executable, str(SCORE), str(gold), str(llm), *args],
            capture_output=True,
            text=True,
        )

    def test_join_check_and_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            gold, llm = self.write_pair(
                tmp,
                [finding("a"), finding("b")],
                [finding("a")],
            )
            out = Path(tmp) / "scorecard.md"
            result = self.run_score(gold, llm, "--output", str(out), "--name", "demo")
            self.assertEqual(result.returncode, 0, result.stderr)
            text = out.read_text(encoding="utf-8")
        self.assertIn("=== Triage Scorecard: demo ===", text)
        self.assertIn("Missing from LLM: 1", text)
        self.assertIn("Extra in LLM: 0", text)
        self.assertIn("Coverage: 100.0%", text)

    def test_critical_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            gold, llm = self.write_pair(
                tmp,
                [finding("a", verdict="likely_real")],
                [finding("a", verdict="false_positive")],
            )
            result = self.run_score(gold, llm, "--fail-on-critical")
        self.assertEqual(result.returncode, 1)
        self.assertIn("[CRITICAL] False negatives", result.stdout)

    def test_json_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            gold, llm = self.write_pair(
                tmp,
                [finding("a", verdict="likely_real")],
                [finding("a", verdict="likely_real")],
            )
            result = self.run_score(gold, llm, "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["totals"]["tp"], 1)
        self.assertEqual(data["totals"]["accuracy"], 1.0)
        self.assertEqual(data["critical_false_negatives"], [])


if __name__ == "__main__":
    unittest.main()
