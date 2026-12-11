"""Tests for path classification and .scanignore handling."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

import classifier
import scanignore


def finding(location="src/config.py:10", tool="gitleaks", title="Generic API Key"):
    return SimpleNamespace(location=location, tool=tool, title=title)


class ClassifierTests(unittest.TestCase):
    def test_classify_test_paths(self):
        cases = [
            "src/test/fake_rtc_certificate_generator.h",
            "tests/integration/config.json",
            "mocks/dummy_data.py",
            "pkg/__tests__/api.spec.ts",
            "src/app.test.js",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(classifier.classify_path(path), "likely_test")

    def test_classify_vendor_paths(self):
        cases = [
            "third_party/faac-1.28/docs/faac.html",
            "node_modules/lodash/index.js",
            "vendor/github.com/foo/bar.go",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(classifier.classify_path(path), "likely_vendor")

    def test_classify_docs_paths(self):
        self.assertEqual(classifier.classify_path("docs/security.md"), "likely_docs")
        self.assertEqual(classifier.classify_path("README.md"), "likely_docs")

    def test_classify_unknown_paths(self):
        cases = [
            "Prj-Win/DlgRtmpPull.cpp",
            "src/main/auth/token_manager.py",
            "Prj-Android/app/src/main/AndroidManifest.xml",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(classifier.classify_path(path), "unknown")


class ScanignoreTests(unittest.TestCase):
    def test_missing_file_is_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(scanignore.load_scanignore(tmp), [])

    def test_accepts_list_or_rules_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".scanignore"
            path.write_text(json.dumps([{"path": "src/config.py"}]), encoding="utf-8")
            self.assertEqual(len(scanignore.load_scanignore(tmp)), 1)
            path.write_text(json.dumps({"rules": [{"path": "src/config.py"}]}), encoding="utf-8")
            self.assertEqual(len(scanignore.load_scanignore(tmp)), 1)

    def test_invalid_json_is_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".scanignore").write_text("{not json", encoding="utf-8")
            self.assertEqual(scanignore.load_scanignore(tmp), [])

    def test_explicit_path_suppression(self):
        rules = [{"path": "src/config.py", "reason": "Intentional placeholder"}]
        suppression = scanignore.check_suppression(finding(), rules)
        self.assertIsNotNone(suppression)
        self.assertIn("Intentional placeholder", suppression["reason"])

    def test_glob_and_tool_rule_suppression(self):
        rules = [{"path": "docs/*.md", "reason": "Docs examples"}]
        self.assertIsNotNone(
            scanignore.check_suppression(finding(location="docs/setup.md:3"), rules)
        )
        rules = [{"tool": "gitleaks", "rule": "generic api key", "reason": "Fixture"}]
        self.assertIsNotNone(scanignore.check_suppression(finding(), rules))

    def test_non_matching_path_is_not_suppressed(self):
        rules = [{"path": "src/config.py"}]
        self.assertIsNone(
            scanignore.check_suppression(finding(location="src/other.py:10"), rules)
        )

    def test_rule_without_selectors_is_ignored(self):
        self.assertIsNone(
            scanignore.check_suppression(finding(), [{"reason": "match everything"}])
        )

    def test_load_scanignore_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "global.json"
            path.write_text(json.dumps({"rules": [
                {"path": "third_party/*", "tool": "gitleaks"}
            ]}), encoding="utf-8")
            rules = scanignore.load_scanignore_file(str(path))
            self.assertEqual(len(rules), 1)
            self.assertEqual(rules[0]["_source"], str(path))

    def test_kit_example_loads(self):
        rules = scanignore.load_scanignore_file(str(ROOT / "kit-scanignore.example.json"))
        self.assertGreaterEqual(len(rules), 1)


if __name__ == "__main__":
    unittest.main()
