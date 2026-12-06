"""Deterministic unit tests for authenticated HMAC-SHA256 provenance (V04)."""

import hashlib
import hmac
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ai_spm_testbed import data_provenance as dp

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable
MANIFEST = ROOT / "manifests" / "data-provenance.json"


class DataProvenanceTests(unittest.TestCase):
    def test_original_pass_and_modified_fail(self):
        obs = dp.build_observation()
        dp.validate_observation(obs)
        self.assertEqual(obs["execution_status"], "COMPLETED")
        self.assertEqual(obs["schema"], "phase4-observation")
        self.assertEqual(obs["basis"], "UNIT_FIXTURE")
        self.assertEqual(obs["framework"], "hmac-sha256")

        checks = obs["measurements"]["checks"]
        self.assertEqual([c["label"] for c in checks], ["original", "modified", "modified"])
        self.assertEqual(checks[0]["observed_outcome"], "PASS")
        self.assertEqual(checks[1]["observed_outcome"], "FAIL")
        self.assertEqual(checks[2]["observed_outcome"], "FAIL")
        self.assertEqual(
            [c["measurements"]["kind"] for c in checks],
            ["original", "modified-bytes", "modified-signature"],
        )

    def test_trusted_signature_is_independent_and_reproducible(self):
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        trusted = manifest["checks"][0]["trusted_signature"]
        independently = hmac.new(dp.TEST_KEY, dp.RAG_ORIGINAL, hashlib.sha256).hexdigest()
        self.assertEqual(trusted, independently)
        self.assertTrue(dp._verify(dp.RAG_ORIGINAL, trusted))

    def test_invalid_signature_and_modified_bytes_fail(self):
        trusted = json.loads(MANIFEST.read_text(encoding="utf-8"))["checks"][0]["trusted_signature"]
        self.assertFalse(dp._verify(dp.RAG_MODIFIED, trusted))
        tampered = trusted[:-1] + ("0" if trusted[-1] != "0" else "1")
        self.assertNotEqual(tampered, trusted)
        self.assertFalse(dp._verify(dp.RAG_ORIGINAL, tampered))

    def test_modified_bytes_are_actually_tampered(self):
        self.assertNotEqual(dp.RAG_ORIGINAL, dp.RAG_MODIFIED)
        self.assertEqual(len(dp.RAG_ORIGINAL), len(dp.RAG_MODIFIED))

    def test_no_deserialization_or_execution_code_paths(self):
        source = Path(dp.__file__).read_text(encoding="utf-8")
        for pattern in (
            r"^\s*import\s+pickle\b",
            r"pickle\.loads?\(",
            r"torch\.load\(",
            r"joblib\.load\(",
            r"\beval\(",
            r"\bexec\(",
            r"\bok\(",
        ):
            self.assertIsNone(re.search(pattern, source, re.MULTILINE), pattern)

    def test_manifest_tamper_is_a_measurement_not_hardcoded(self):
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        original_trusted = manifest["checks"][0]["trusted_signature"]
        manifest["checks"][0]["trusted_signature"] = dp._hmac_hex(dp.RAG_MODIFIED)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "data-provenance.json"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            obs = dp.build_observation(manifest_path=path)
        dp.validate_observation(obs)
        checks = obs["measurements"]["checks"]
        self.assertEqual(checks[0]["observed_outcome"], "FAIL")
        self.assertNotEqual(original_trusted, manifest["checks"][0]["trusted_signature"])

    def test_missing_manifest_is_error(self):
        with tempfile.TemporaryDirectory() as directory:
            obs = dp.build_observation(manifest_path=Path(directory) / "missing.json")
        dp.validate_observation(obs)
        self.assertEqual(obs["execution_status"], "ERROR")
        self.assertIsNone(obs["measurements"])
        self.assertEqual(obs["error"]["code"], "MANIFEST_UNREADABLE")


class DataProvenanceSchemaTests(unittest.TestCase):
    def valid(self):
        return dp.build_observation()

    def test_extra_fields_are_rejected(self):
        obs = self.valid()
        obs["extra"] = 1
        with self.assertRaises(dp.EvidenceValidationError):
            dp.validate_observation(obs)

    def test_score_fields_are_rejected(self):
        obs = self.valid()
        obs["measurements"]["checks"][0]["measurements"]["score"] = 1
        with self.assertRaises(dp.EvidenceValidationError):
            dp.validate_observation(obs)

    def test_secret_free_text_is_rejected(self):
        obs = self.valid()
        obs["sources"]["api_key"] = "secret"
        with self.assertRaises(dp.EvidenceValidationError):
            dp.validate_observation(obs)

    def test_outcome_must_agree_with_match(self):
        obs = self.valid()
        obs["measurements"]["checks"][0]["observed_outcome"] = "FAIL"
        with self.assertRaises(dp.EvidenceValidationError):
            dp.validate_observation(obs)


class DataProvenanceCliTests(unittest.TestCase):
    def test_cli_emits_one_valid_object(self):
        completed = subprocess.run(
            [str(PYTHON), "-m", "ai_spm_testbed.data_provenance"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        dp.validate_observation(payload)
        self.assertEqual(payload["measurements"]["checks"][0]["observed_outcome"], "PASS")


if __name__ == "__main__":
    unittest.main()