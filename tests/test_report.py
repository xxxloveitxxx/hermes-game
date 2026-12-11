"""Tests for bin/report.py and bin/scan-list.sh."""
import base64
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "bin" / "report.py"
SCAN_LIST = ROOT / "bin" / "scan-list.sh"

spec = importlib.util.spec_from_file_location("report", REPORT)
report = importlib.util.module_from_spec(spec)
sys.modules["report"] = report
spec.loader.exec_module(report)


def write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


class SeverityTests(unittest.TestCase):
    def test_normalizes_common_values(self):
        cases = {
            "CRITICAL": "critical",
            "ERROR": "high",
            "HIGH": "high",
            "WARNING": "medium",
            "MODERATE": "medium",
            "INFO": "info",
            "note": "low",
            "informational": "low",
            "weird": "medium",
            "": "medium",
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(report.normalize_severity(value), expected)


class LoaderTests(unittest.TestCase):
    def test_semgrep_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "semgrep.json"
            write_json(path, {
                "results": [{
                    "check_id": "python.lang.security.eval",
                    "path": "app.py",
                    "start": {"line": 10},
                    "extra": {
                        "severity": "ERROR",
                        "message": "Avoid eval",
                        "metadata": {
                            "references": ["https://example.test/rule"],
                            "fix": "Use ast.literal_eval",
                        },
                    },
                }]
            })
            findings = report.load_semgrep(str(path))
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.tool, "semgrep")
        self.assertEqual(finding.title, "eval")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.location, "app.py:10")
        self.assertEqual(finding.description, "Avoid eval")
        self.assertEqual(finding.remediation, "Use ast.literal_eval")
        self.assertEqual(finding.reference, "https://example.test/rule")

    def test_trivy_vulnerability_secret_misconfig(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trivy.json"
            write_json(path, {"Results": [{
                "Target": "requirements.txt",
                "Vulnerabilities": [{
                    "VulnerabilityID": "CVE-2099-0001",
                    "PkgName": "pillow",
                    "InstalledVersion": "1.0",
                    "FixedVersion": "2.0",
                    "Severity": "CRITICAL",
                    "Title": "Bad pillow",
                    "PrimaryURL": "https://cve.test/1",
                }],
                "Secrets": [{
                    "RuleID": "aws-access-key",
                    "Title": "AWS Access Key",
                    "Severity": "HIGH",
                    "StartLine": 3,
                }],
                "Misconfigurations": [{
                    "ID": "DS001",
                    "Title": "Runs as root",
                    "Severity": "MEDIUM",
                    "Description": "Container runs as root",
                    "Resolution": "Add a USER instruction",
                    "References": ["https://example.test/ds001"],
                    "CauseMetadata": {"StartLine": 5},
                }],
            }]})
            findings = report.load_trivy(str(path))
        self.assertEqual(len(findings), 3)
        by_title = {finding.title: finding for finding in findings}
        vuln = by_title["CVE-2099-0001 in pillow"]
        self.assertEqual(vuln.severity, "critical")
        self.assertEqual(vuln.remediation, "Upgrade pillow to 2.0.")
        self.assertEqual(vuln.location, "requirements.txt")
        secret = by_title["AWS Access Key"]
        self.assertEqual(secret.location, "requirements.txt:3")
        misconfig = by_title["Runs as root"]
        self.assertEqual(misconfig.location, "requirements.txt:5")
        self.assertEqual(misconfig.remediation, "Add a USER instruction")

    def test_gitleaks_accepts_list_and_object(self):
        item = {
            "Description": "AWS Access Key",
            "File": "app.py",
            "StartLine": 4,
            "RuleID": "aws-access-key",
        }
        with tempfile.TemporaryDirectory() as tmp:
            list_path = Path(tmp) / "list.json"
            obj_path = Path(tmp) / "obj.json"
            write_json(list_path, [item])
            write_json(obj_path, {"findings": [item]})
            from_list = report.load_gitleaks(str(list_path))
            from_obj = report.load_gitleaks(str(obj_path))
        self.assertEqual(len(from_list), 1)
        self.assertEqual(len(from_obj), 1)
        self.assertEqual(from_list[0].severity, "high")
        self.assertEqual(from_list[0].location, "app.py:4")


class DedupeTests(unittest.TestCase):
    def test_merges_same_secret_location_across_tools(self):
        findings = [
            report.Finding(tool="trivy", title="AWS Access Key", severity="critical", location="app.py:4"),
            report.Finding(tool="gitleaks", title="AWS Access Key", severity="high", location="app.py:4"),
        ]
        merged = report.dedupe(findings)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].severity, "critical")

    def test_keeps_distinct_locations(self):
        findings = [
            report.Finding(tool="semgrep", title="eval", severity="high", location="a.py:1"),
            report.Finding(tool="semgrep", title="eval", severity="high", location="a.py:2"),
        ]
        self.assertEqual(len(report.dedupe(findings)), 2)

    def test_keeps_distinct_titles(self):
        findings = [
            report.Finding(tool="semgrep", title="eval", severity="high", location="a.py:1"),
            report.Finding(tool="semgrep", title="exec", severity="high", location="a.py:1"),
        ]
        self.assertEqual(len(report.dedupe(findings)), 2)


class RenderTests(unittest.TestCase):
    def test_report_contains_summary_and_finding(self):
        findings = [
            report.Finding(
                tool="trivy",
                title="CVE-2099-0001 in pillow",
                severity="critical",
                location="requirements.txt",
                description="Bad pillow",
                remediation="Upgrade pillow to 2.0.",
                reference="https://cve.test/1",
            )
        ]
        text = report.render(findings, "target", "Acme", 5, "semgrep: 1.0")
        self.assertIn("# Security Audit — Acme", text)
        self.assertIn("| Critical | 1 |", text)
        self.assertIn("CVE-2099-0001 in pillow", text)
        self.assertIn("requirements.txt", text)
        self.assertIn("Upgrade pillow to 2.0.", text)


class EnrichmentTests(unittest.TestCase):
    def run_report(self, outdir, *args):
        return subprocess.run(
            [sys.executable, str(REPORT), "--out", str(outdir), "--target", "target", *args],
            capture_output=True,
            text=True,
        )

    def _jwt(self, role):
        payload = base64.urlsafe_b64encode(
            json.dumps({"role": role, "iss": "supabase"}).encode()
        ).decode().rstrip("=")
        return f"eyJhbGciOiJIUzI1NiJ9.{payload}.signature"

    def test_gitleaks_jwt_role_and_source_snippet(self):
        token = self._jwt("service_role")
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            (outdir / "render.yaml").write_text(
                f"SUPABASE_SERVICE_ROLE_KEY: {token}\n",
                encoding="utf-8",
            )
            write_json(outdir / "gitleaks.json", [{
                "Description": "Uncovered a JSON Web Token",
                "RuleID": "jwt",
                "File": "render.yaml",
                "StartLine": 1,
                "Secret": "REDACTED",
                "Match": "REDACTED",
            }])
            result = self.run_report(outdir, "--scan-root", tmp)
            self.assertEqual(result.returncode, 0)
            data = json.loads((outdir / "report.json").read_text(encoding="utf-8"))
            item = data["findings"][0]
        self.assertEqual(item["secret_type"], "jwt")
        self.assertEqual(item["jwt_role"], "service_role")
        self.assertEqual(item["value_prefix"], "eyJh")
        self.assertEqual(item["value_length"], len(token))
        self.assertIn("SUPABASE_SERVICE_ROLE_KEY", item["masked_snippet"])
        self.assertIn("***", item["masked_snippet"])
        self.assertNotIn(token, item["masked_snippet"])

    def test_gitleaks_generic_key_prefix_and_length(self):
        key = "gsk_test_1234567890abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            (outdir / ".env").write_text(f"GROQ_API_KEY={key}\n", encoding="utf-8")
            write_json(outdir / "gitleaks.json", [{
                "Description": "Detected a Generic API Key",
                "RuleID": "generic-api-key",
                "File": ".env",
                "StartLine": 1,
                "Secret": "REDACTED",
                "Match": "REDACTED",
            }])
            result = self.run_report(outdir, "--scan-root", tmp)
            self.assertEqual(result.returncode, 0)
            data = json.loads((outdir / "report.json").read_text(encoding="utf-8"))
            item = data["findings"][0]
        self.assertEqual(item["secret_type"], "groq_api_key")
        self.assertEqual(item["value_prefix"], "gsk_")
        self.assertEqual(item["value_length"], len(key))
        self.assertIn("GROQ_API_KEY=***", item["masked_snippet"])
        self.assertNotIn(key, item["masked_snippet"])

    def test_semgrep_snippet_falls_back_to_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            (outdir / "app.py").write_text(
                'return redirect(f"/dashboard?user_id={user_id}")\n',
                encoding="utf-8",
            )
            write_json(outdir / "semgrep.json", {"results": [{
                "check_id": "python.flask.security.open-redirect",
                "path": "app.py",
                "start": {"line": 1},
                "extra": {
                    "severity": "ERROR",
                    "message": "open redirect",
                    "metadata": {},
                    "lines": "requires login",
                },
            }]})
            result = self.run_report(outdir, "--scan-root", tmp)
            self.assertEqual(result.returncode, 0)
            data = json.loads((outdir / "report.json").read_text(encoding="utf-8"))
            item = data["findings"][0]
        self.assertIn("return redirect", item["masked_snippet"])
        self.assertNotIn("requires login", item["masked_snippet"])
        self.assertEqual(item["secret_type"], "none")

    def test_semgrep_yaml_block_includes_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            (outdir / "run.yml").write_text(
                "jobs:\n"
                "  test:\n"
                "    steps:\n"
                "      - run: |\n"
                '          echo "${{ github.event.issue.title }}"\n',
                encoding="utf-8",
            )
            write_json(outdir / "semgrep.json", {"results": [{
                "check_id": "yaml.github-actions.security.run-shell-injection.run-shell-injection",
                "path": "run.yml",
                "start": {"line": 4},
                "extra": {
                    "severity": "ERROR",
                    "message": "shell injection",
                    "metadata": {},
                    "lines": "requires login",
                },
            }]})
            result = self.run_report(outdir, "--scan-root", tmp)
            self.assertEqual(result.returncode, 0)
            data = json.loads((outdir / "report.json").read_text(encoding="utf-8"))
            item = data["findings"][0]
        self.assertIn("run: |", item["masked_snippet"])
        self.assertIn("github.event.issue.title", item["masked_snippet"])
        self.assertNotIn("requires login", item["masked_snippet"])
        self.assertEqual(item["secret_type"], "none")

    def test_jwt_role_anon(self):
        self.assertEqual(report._derive_jwt_role(self._jwt("anon")), "anon")


class CliTests(unittest.TestCase):
    def run_report(self, outdir, *args):
        return subprocess.run(
            [sys.executable, str(REPORT), "--out", str(outdir), "--target", "target", *args],
            capture_output=True,
            text=True,
        )

    def test_fail_on_critical_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            write_json(outdir / "trivy.json", {"Results": [{
                "Target": "requirements.txt",
                "Vulnerabilities": [{
                    "VulnerabilityID": "CVE-2099-0001",
                    "PkgName": "pillow",
                    "Severity": "CRITICAL",
                }],
            }]})
            result = self.run_report(outdir, "--fail-on", "critical")
            self.assertEqual(result.returncode, 1)
            self.assertIn("FAIL: 1 finding(s) at or above critical", result.stderr)
            self.assertTrue((outdir / "report.md").exists())

    def test_fail_on_none_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            write_json(outdir / "trivy.json", {"Results": [{
                "Target": "requirements.txt",
                "Vulnerabilities": [{
                    "VulnerabilityID": "CVE-2099-0001",
                    "PkgName": "pillow",
                    "Severity": "CRITICAL",
                }],
            }]})
            result = self.run_report(outdir)
            self.assertEqual(result.returncode, 0)

    def _semgrep_fixture(self, outdir, count):
        results = []
        for index in range(count):
            results.append({
                "check_id": f"rule{index}",
                "path": f"file{index}.py",
                "start": {"line": index + 1},
                "extra": {
                    "severity": "ERROR",
                    "message": f"issue {index}",
                    "metadata": {"fix": "apply the fix"},
                },
            })
        write_json(outdir / "semgrep.json", {"results": results})

    def test_free_report_truncates_and_omits_fixes(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            self._semgrep_fixture(outdir, 7)
            result = self.run_report(outdir, "--free")
            self.assertEqual(result.returncode, 0)
            text = (outdir / "report.md").read_text(encoding="utf-8")
            self.assertEqual(text.count("\n### "), 5)
            self.assertIn("2 more unclassified finding(s) are not shown.", text)
            self.assertIn("comprehensive paid engagement", text)
            self.assertNotIn("- **Fix:**", text)

    def test_default_report_lists_all_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            self._semgrep_fixture(outdir, 7)
            result = self.run_report(outdir)
            self.assertEqual(result.returncode, 0)
            text = (outdir / "report.md").read_text(encoding="utf-8")
            self.assertEqual(text.count("\n### "), 7)
            self.assertIn("- **Fix:**", text)
            self.assertNotIn("comprehensive paid engagement", text)

    def test_free_report_with_fewer_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            self._semgrep_fixture(outdir, 2)
            result = self.run_report(outdir, "--free")
            self.assertEqual(result.returncode, 0)
            text = (outdir / "report.md").read_text(encoding="utf-8")
            self.assertEqual(text.count("\n### "), 2)
            self.assertNotIn("more finding(s) are not shown", text)
            self.assertIn("comprehensive paid engagement", text)

    def test_strip_prefix_normalizes_and_dedupes(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            write_json(outdir / "gitleaks.json", [
                {"Description": "AWS Access Key", "File": f"{tmp}/secrets.txt", "StartLine": 1},
                {"Description": "AWS Access Key", "File": "secrets.txt", "StartLine": 1},
            ])
            result = self.run_report(outdir, "--strip-prefix", tmp)
            self.assertEqual(result.returncode, 0)
            text = (outdir / "report.md").read_text(encoding="utf-8")
            self.assertIn("`secrets.txt:1`", text)
            self.assertNotIn(tmp, text)
            self.assertEqual(text.count("\n### "), 1)

    def test_test_path_is_classified_not_dropped(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            write_json(outdir / "gitleaks.json", [{
                "Description": "Generic API Key",
                "File": "tests/integration/test_api.py",
                "StartLine": 42,
            }])
            result = self.run_report(outdir, "--scan-root", tmp)
            self.assertEqual(result.returncode, 0)
            text = (outdir / "report.md").read_text(encoding="utf-8")
            self.assertIn("tests/integration/test_api.py:42", text)
            self.assertIn("Context:** likely_test", text)
            self.assertEqual(text.count("\n### "), 1)

    def test_scanignore_logs_and_keeps_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            (outdir / ".scanignore").write_text(json.dumps([
                {"path": "src/config.py", "reason": "Intentional placeholder"}
            ]), encoding="utf-8")
            write_json(outdir / "gitleaks.json", [{
                "Description": "Generic API Key",
                "File": "src/config.py",
                "StartLine": 10,
            }])
            result = self.run_report(outdir, "--scan-root", tmp)
            self.assertEqual(result.returncode, 0)
            text = (outdir / "report.md").read_text(encoding="utf-8")
            self.assertIn("Context:** suppressed: Intentional placeholder", text)
            suppressed = json.loads((outdir / "suppressed.json").read_text(encoding="utf-8"))
            self.assertEqual(len(suppressed), 1)
            self.assertEqual(suppressed[0]["reason"], "Intentional placeholder")
            self.assertEqual(suppressed[0]["classified_as"], "unknown")

    def test_global_scanignore_applies(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            global_rules = outdir / "global.json"
            global_rules.write_text(json.dumps({"rules": [
                {"path": "tests/*", "tool": "gitleaks", "reason": "Global test fixture rule"}
            ]}), encoding="utf-8")
            write_json(outdir / "gitleaks.json", [{
                "Description": "Generic API Key",
                "File": "tests/test_api.py",
                "StartLine": 1,
            }])
            result = self.run_report(
                outdir, "--scan-root", tmp, "--global-scanignore", str(global_rules)
            )
            self.assertEqual(result.returncode, 0)
            text = (outdir / "report.md").read_text(encoding="utf-8")
            self.assertIn("Context:** suppressed: Global test fixture rule", text)
            suppressed = json.loads((outdir / "suppressed.json").read_text(encoding="utf-8"))
            self.assertEqual(suppressed[0]["rule_file"], str(global_rules))

    def test_target_scanignore_takes_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            (outdir / ".scanignore").write_text(json.dumps([
                {"path": "src/config.py", "reason": "Target rule"}
            ]), encoding="utf-8")
            global_rules = outdir / "global.json"
            global_rules.write_text(json.dumps({"rules": [
                {"path": "src/config.py", "reason": "Global rule"}
            ]}), encoding="utf-8")
            write_json(outdir / "gitleaks.json", [{
                "Description": "Generic API Key",
                "File": "src/config.py",
                "StartLine": 10,
            }])
            result = self.run_report(
                outdir, "--scan-root", tmp, "--global-scanignore", str(global_rules)
            )
            self.assertEqual(result.returncode, 0)
            text = (outdir / "report.md").read_text(encoding="utf-8")
            self.assertIn("suppressed: Target rule", text)
            self.assertNotIn("suppressed: Global rule", text)

    def test_free_preview_hides_classified_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            write_json(outdir / "gitleaks.json", [
                {"Description": "Generic API Key", "File": "tests/test_api.py", "StartLine": 1},
                {"Description": "Generic API Key", "File": "src/app.py", "StartLine": 2},
            ])
            result = self.run_report(outdir, "--scan-root", tmp, "--free")
            self.assertEqual(result.returncode, 0)
            text = (outdir / "report.md").read_text(encoding="utf-8")
            self.assertIn("src/app.py:2", text)
            self.assertNotIn("tests/test_api.py:1", text)
            self.assertIn("classified as test/vendor/docs or suppressed", text)

    def test_report_json_masks_secrets_and_has_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            secret = "AKIAIOSFODNN7EXAMPLE"
            write_json(outdir / "gitleaks.json", [{
                "Description": "Generic API Key",
                "RuleID": "generic-api-key",
                "File": "src/config.py",
                "StartLine": 10,
                "Secret": secret,
                "Match": f'aws_key = "{secret}"',
                "Commit": "abc123",
                "Date": "2026-01-01T00:00:00Z",
            }])
            result = self.run_report(outdir)
            self.assertEqual(result.returncode, 0)
            raw = (outdir / "report.json").read_text(encoding="utf-8")
            self.assertNotIn(secret, raw)
            data = json.loads(raw)
            self.assertEqual(data["schema_version"], "1.1")
            self.assertEqual(len(data["findings"]), 1)
            item = data["findings"][0]
            self.assertTrue(item["finding_id"].startswith("sha256:"))
            self.assertTrue(item["masked_value"].startswith("AKIA"))
            self.assertIn("***", item["masked_snippet"])

    def test_invalid_json_warns_and_continues(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            (outdir / "semgrep.json").write_text("<html>rate limited</html>", encoding="utf-8")
            result = self.run_report(outdir)
            self.assertEqual(result.returncode, 0)
            self.assertIn("could not read", result.stderr)
            self.assertTrue((outdir / "report.md").exists())

    def test_missing_files_warn(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_report(Path(tmp))
            self.assertEqual(result.returncode, 0)
            self.assertIn("not found", result.stderr)


class ScanListTests(unittest.TestCase):
    def test_dry_run_parses_urls(self):
        with tempfile.TemporaryDirectory() as tmp:
            listfile = Path(tmp) / "repos.txt"
            listfile.write_text(
                "# comment\n"
                "\n"
                "https://github.com/owner/repo1\n"
                "https://github.com/owner/repo2.git\n"
                "https://github.com/owner/repo3/\n"
                "git@github.com:owner/repo4\n"
                "https://gitlab.com/group/proj\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                ["bash", str(SCAN_LIST), "--dry-run", str(listfile)],
                capture_output=True,
                text=True,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Dry run: 5 repositories", result.stdout)
        self.assertIn("https://github.com/owner/repo1 -> owner_repo1", result.stdout)
        self.assertIn("https://github.com/owner/repo2 -> owner_repo2", result.stdout)
        self.assertIn("https://github.com/owner/repo3 -> owner_repo3", result.stdout)
        self.assertIn("git@github.com:owner/repo4 -> owner_repo4", result.stdout)
        self.assertIn("https://gitlab.com/group/proj -> gitlab_com_group_proj", result.stdout)

    def test_missing_list_exits_nonzero(self):
        result = subprocess.run(
            ["bash", str(SCAN_LIST), "--dry-run", "/nonexistent/repos.txt"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("not found", result.stderr)


if __name__ == "__main__":
    unittest.main()
