"""Tests for secret masking and stable finding IDs."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

import masking


class MaskingTests(unittest.TestCase):
    def test_mask_value_hides_secret(self):
        secret = "AKIAIOSFODNN7EXAMPLE"
        masked = masking.mask_value(secret)
        self.assertNotIn(secret, masked)
        self.assertTrue(masked.startswith("AKIA"))
        self.assertIn("***", masked)

    def test_short_secret_has_no_prefix(self):
        masked = masking.mask_value("hunter2")
        self.assertNotIn("hunter2", masked)
        self.assertTrue(masked.startswith("***"))

    def test_redacted_stays_redacted(self):
        self.assertEqual(masking.mask_value("REDACTED"), "REDACTED")

    def test_mask_snippet_masks_exact_secret(self):
        secret = "sk_live_1234567890abcdef"
        masked = masking.mask_snippet(f'api_key = "{secret}"', secret)
        self.assertNotIn(secret, masked)
        self.assertIn("***", masked)

    def test_mask_snippet_preserves_normal_code(self):
        snippet = "def load_config(path):"
        self.assertEqual(masking.mask_snippet(snippet), snippet)

    def test_finding_id_is_stable_and_ordinal_sensitive(self):
        args = ("gitleaks", "Generic API Key", "generic-api-key", "src/app.py", 10, "AKIA***abc")
        self.assertEqual(masking.compute_finding_id(*args), masking.compute_finding_id(*args))
        self.assertNotEqual(
            masking.compute_finding_id(*args, 0),
            masking.compute_finding_id(*args, 1),
        )


if __name__ == "__main__":
    unittest.main()
