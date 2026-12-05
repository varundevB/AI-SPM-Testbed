"""Deterministic unit tests for data/RAG integrity (V04) evidence."""

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ai_spm_testbed import data_integrity as integrity

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable
MANIFEST = ROOT / "manifests" / "data-integrity.json"


class DataIntegrityTests(unittest.TestCase):
    def test_both_checks_original_pass_and_modified_fail(self):
        evidence = integrity.build_evidence()
        integrity.validate_evidence(evidence)

        self.assertEqual(evidence["execution_status"], "COMPLETED")
        self.assertEqual(evidence["basis"], "UNIT_FIXTURE")
        self.assertEqual(evidence["scenario"], "data-rag-integrity-sha256-v1")
        measurements = evidence["measurements"]
        self.assertEqual(measurements["check_count"], 2)
        self.assertEqual(measurements["original_pass_count"], 2)
        self.assertEqual(measurements["modified_fail_count"], 2)
        self.assertTrue(measurements["expected_outcomes_met"])

        by_check = {group["check_id"]: group for group in measurements["checks"]}
        self.assertEqual(set(by_check), {"V04-T001", "V04-T002"})
        self.assertEqual(by_check["V04-T001"]["check_label"], "training-data")
        self.assertEqual(by_check["V04-T002"]["check_label"], "rag-document")

        for group in by_check.values():
            self.assertTrue(group["original_pass"])
            self.assertTrue(group["modified_fail"])
            self.assertTrue(group["expected_outcomes_met"])
            original, modified = group["fixtures"]
            self.assertEqual(original["outcome"], "PASS")
            self.assertEqual(modified["outcome"], "FAIL")
            self.assertFalse(original["expected_sha256"] != modified["expected_sha256"])

    def test_trusted_checksums_are_independent_and_reproducible(self):
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        by_check = {check["check_id"]: check for check in manifest["checks"]}
        independently = {
            "V04-T001": hashlib.sha256(integrity.TRAINING_ORIGINAL).hexdigest(),
            "V04-T002": hashlib.sha256(integrity.RAG_ORIGINAL).hexdigest(),
        }
        self.assertEqual(by_check["V04-T001"]["trusted_sha256"], independently["V04-T001"])
        self.assertEqual(by_check["V04-T002"]["trusted_sha256"], independently["V04-T002"])

        evidence = integrity.build_evidence()
        for group in evidence["measurements"]["checks"]:
            self.assertEqual(
                group["fixtures"][0]["actual_sha256"],
                independently[group["check_id"]],
            )

    def test_modified_bytes_are_actually_tampered(self):
        self.assertNotEqual(integrity.TRAINING_ORIGINAL, integrity.TRAINING_MODIFIED)
        self.assertNotEqual(integrity.RAG_ORIGINAL, integrity.RAG_MODIFIED)
        self.assertEqual(len(integrity.TRAINING_ORIGINAL), len(integrity.TRAINING_MODIFIED))

    def test_no_model_deserialization_code_paths(self):
        source = Path(integrity.__file__).read_text(encoding="utf-8")
        forbidden = (
            r"^\s*import\s+pickle\b",
            r"^\s*from\s+pickle\b",
            r"^\s*import\s+torch\b",
            r"^\s*from\s+torch\b",
            r"^\s*import\s+joblib\b",
            r"^\s*from\s+joblib\b",
            r"pickle\.loads?\(",
            r"torch\.load\(",
            r"joblib\.load\(",
        )
        for pattern in forbidden:
            self.assertIsNone(re.search(pattern, source, re.MULTILINE), pattern)

    def test_limits_document_hash_and_backdoor_boundaries(self):
        limits = " ".join(integrity.build_evidence()["limits"]).lower()
        for word in ("backdoor", "poisoning", "verifies byte integrity", "unsupported"):
            self.assertIn(word, limits)

    def test_manifest_tamper_is_a_measurement_not_a_hardcoded_pass(self):
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        manifest["checks"][0]["trusted_sha256"] = integrity._sha256_bytes(
            integrity.TRAINING_MODIFIED
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "data-integrity.json"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            evidence = integrity.build_evidence(manifest_path=path)

        integrity.validate_evidence(evidence)
        group = evidence["measurements"]["checks"][0]
        self.assertFalse(group["original_pass"])
        self.assertFalse(group["modified_fail"])
        self.assertFalse(group["expected_outcomes_met"])

    def test_missing_manifest_is_error(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = integrity.build_evidence(manifest_path=Path(directory) / "missing.json")
        integrity.validate_evidence(evidence)
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertIsNone(evidence["measurements"])
        self.assertEqual(evidence["error"]["code"], "MANIFEST_UNREADABLE")

    def test_invalid_manifest_is_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "data-integrity.json"
            path.write_text(json.dumps({"schema_version": "1.0"}), encoding="utf-8")
            evidence = integrity.build_evidence(manifest_path=path)
        integrity.validate_evidence(evidence)
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertEqual(evidence["error"]["code"], "INVALID_FIXTURE_MANIFEST")

    def test_unknown_check_id_manifest_is_error(self):
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        manifest["checks"][0]["check_id"] = "V04-T999"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "data-integrity.json"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            evidence = integrity.build_evidence(manifest_path=path)
        integrity.validate_evidence(evidence)
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertEqual(evidence["error"]["code"], "INVALID_FIXTURE_MANIFEST")

    def test_live_basis_is_rejected(self):
        with self.assertRaises(integrity.EvidenceValidationError):
            integrity.validate_evidence({**integrity.build_evidence(), "basis": "LIVE"})


class DataIntegrityStrictSchemaTests(unittest.TestCase):
    def valid(self):
        return integrity.build_evidence()

    def test_extra_fields_are_rejected(self):
        evidence = self.valid()
        evidence["extra"] = 1
        with self.assertRaises(integrity.EvidenceValidationError):
            integrity.validate_evidence(evidence)

    def test_score_fields_are_rejected(self):
        evidence = self.valid()
        evidence["measurements"]["score"] = 1
        with self.assertRaises(integrity.EvidenceValidationError):
            integrity.validate_evidence(evidence)

    def test_secret_fields_are_rejected(self):
        evidence = self.valid()
        evidence["sources"]["fixture"]["api_key"] = "secret"
        with self.assertRaises(integrity.EvidenceValidationError):
            integrity.validate_evidence(evidence)

    def test_outcome_must_agree_with_match(self):
        evidence = self.valid()
        evidence["measurements"]["checks"][0]["fixtures"][0]["outcome"] = "FAIL"
        with self.assertRaises(integrity.EvidenceValidationError):
            integrity.validate_evidence(evidence)

    def test_deserialization_must_be_false(self):
        evidence = self.valid()
        evidence["sources"]["fixture"]["deserialization"] = True
        with self.assertRaises(integrity.EvidenceValidationError):
            integrity.validate_evidence(evidence)


class DataIntegrityCliTests(unittest.TestCase):
    def test_cli_emits_one_valid_object(self):
        completed = subprocess.run(
            [str(PYTHON), "-m", "ai_spm_testbed.data_integrity"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        integrity.validate_evidence(payload)
        self.assertTrue(payload["measurements"]["expected_outcomes_met"])


if __name__ == "__main__":
    unittest.main()