"""Deterministic unit tests for static pickle opcode safety (V08)."""

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

from ai_spm_testbed import artifact_opcode_safety as aos

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable


def _checks(obs):
    return {c["label"]: c for c in obs["measurements"]["checks"]}


class OpcodeSafetyTests(unittest.TestCase):
    def test_safe_pass_and_unsafe_fail(self):
        obs = aos.build_observation()
        aos.validate_observation(obs)
        self.assertEqual(obs["execution_status"], "COMPLETED")
        self.assertEqual(obs["schema"], "phase4-observation")
        self.assertEqual(obs["basis"], "UNIT_FIXTURE")
        self.assertEqual(obs["framework"], "pickletools-static")

        checks = _checks(obs)
        self.assertEqual(set(checks), {"original", "modified"})
        safe = checks["original"]
        unsafe = checks["modified"]
        self.assertEqual(safe["observed_outcome"], "PASS")
        self.assertFalse(safe["measurements"]["unsafe_callable"])
        self.assertEqual(unsafe["observed_outcome"], "FAIL")
        self.assertTrue(unsafe["measurements"]["unsafe_callable"])
        self.assertEqual(unsafe["measurements"]["forbidden_count"], 1)

    def test_magic_prefix_is_distinguished_from_unsafe_callable(self):
        obs = aos.build_observation()
        checks = _checks(obs)
        # Both fixtures carry the pickle-protocol magic prefix; only the
        # unsafe fixture is flagged, so the prefix is not the trigger.
        self.assertTrue(checks["original"]["measurements"]["magic_prefix"])
        self.assertTrue(checks["modified"]["measurements"]["magic_prefix"])
        self.assertFalse(checks["original"]["measurements"]["unsafe_callable"])
        self.assertTrue(checks["modified"]["measurements"]["unsafe_callable"])

    def test_benign_global_is_not_flagged(self):
        benign = b"\x80\x04" + b"cos\npath\n."
        _, forbidden, _ = aos._detect_forbidden(benign)
        self.assertEqual(forbidden, 0)

    def test_unsafe_global_is_flagged(self):
        _, forbidden, _ = aos._detect_forbidden(b"\x80\x04csystem\nsystem\n.")
        self.assertGreaterEqual(forbidden, 1)

    def test_no_deserialization_or_execution_code_paths(self):
        source = Path(aos.__file__).read_text(encoding="utf-8")
        for pattern in (
            r"^\s*import\s+pickle\b",
            r"pickle\.loads?\(",
            r"torch\.load\(",
            r"joblib\.load\(",
            r"\beval\(",
            r"\bexec\(",
        ):
            self.assertIsNone(re.search(pattern, source, re.MULTILINE), pattern)


class OpcodeSafetySchemaTests(unittest.TestCase):
    def valid(self):
        return aos.build_observation()

    def test_extra_fields_are_rejected(self):
        obs = self.valid()
        obs["extra"] = 1
        with self.assertRaises(aos.EvidenceValidationError):
            aos.validate_observation(obs)

    def test_score_fields_are_rejected(self):
        obs = self.valid()
        obs["measurements"]["checks"][0]["measurements"]["score"] = 1
        with self.assertRaises(aos.EvidenceValidationError):
            aos.validate_observation(obs)

    def test_secret_free_text_is_rejected(self):
        obs = self.valid()
        obs["measurements"]["checks"][0]["measurements"]["api_key"] = "x"
        with self.assertRaises(aos.EvidenceValidationError):
            aos.validate_observation(obs)

    def test_outcome_must_agree_with_unsafe_callable(self):
        obs = self.valid()
        obs["measurements"]["checks"][0]["observed_outcome"] = "FAIL"
        with self.assertRaises(aos.EvidenceValidationError):
            aos.validate_observation(obs)


class OpcodeSafetyCliTests(unittest.TestCase):
    def test_cli_emits_one_valid_object(self):
        completed = subprocess.run(
            [str(PYTHON), "-m", "ai_spm_testbed.artifact_opcode_safety"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        aos.validate_observation(payload)
        self.assertEqual(payload["measurements"]["checks"][0]["observed_outcome"], "PASS")


if __name__ == "__main__":
    unittest.main()