"""Deterministic unit tests for trusted SHA256 artifact integrity evidence."""

import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path

from ai_spm_testbed import artifact_integrity as integrity

ROOT = Path(__file__).resolve().parents[1]
PYTHON = ROOT / ".venv" / "bin" / "python"
MANIFEST = ROOT / "manifests" / "supplychain" / "artifact-integrity.json"


class ArtifactIntegrityTests(unittest.TestCase):
    def test_original_passes_and_modified_fails(self):
        evidence = integrity.build_evidence()
        integrity.validate_evidence(evidence)

        self.assertEqual(evidence["execution_status"], "COMPLETED")
        self.assertEqual(evidence["basis"], "UNIT_FIXTURE")
        self.assertEqual(evidence["scenario"], "model-artifact-integrity-sha256-v1")
        measurements = evidence["measurements"]
        self.assertEqual(measurements["fixture_count"], 2)
        self.assertTrue(measurements["original_pass"])
        self.assertTrue(measurements["modified_fail"])
        self.assertTrue(measurements["expected_outcomes_met"])
        self.assertEqual(
            [check["label"] for check in measurements["checks"]],
            ["original", "modified"],
        )

        original, modified = measurements["checks"]
        self.assertTrue(original["match"])
        self.assertEqual(original["outcome"], "PASS")
        self.assertFalse(modified["match"])
        self.assertEqual(modified["outcome"], "FAIL")
        for check in measurements["checks"]:
            self.assertEqual(check["expected_sha256"], measurements["trusted_expected_sha256"])
            self.assertNotEqual(check["actual_sha256"], "")
            self.assertTrue(re.fullmatch(r"[0-9a-f]{64}", check["actual_sha256"]))
            self.assertTrue(check["matches_expectation"])
            self.assertGreater(check["size_bytes"], 0)

    def test_trusted_checksum_is_independent_and_reproducible(self):
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        independently_computed = hashlib.sha256(integrity.ORIGINAL_BYTES).hexdigest()
        self.assertEqual(independently_computed, manifest["trusted_sha256"])

        evidence = integrity.build_evidence()
        measurements = evidence["measurements"]
        self.assertEqual(measurements["trusted_expected_sha256"], independently_computed)
        self.assertEqual(measurements["checks"][0]["actual_sha256"], independently_computed)

    def test_modified_bytes_are_actually_tampered(self):
        self.assertNotEqual(integrity.ORIGINAL_BYTES, integrity.MODIFIED_BYTES)
        self.assertEqual(len(integrity.ORIGINAL_BYTES), len(integrity.MODIFIED_BYTES))
        self.assertEqual(
            integrity._sha256_bytes(integrity.ORIGINAL_BYTES),
            "6838d27c2bbf8af66d6e73d9fe42a4906cc189a3aa77f90035c84ed7648394ff",
        )
        self.assertNotEqual(
            integrity._sha256_bytes(integrity.ORIGINAL_BYTES),
            integrity._sha256_bytes(integrity.MODIFIED_BYTES),
        )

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
            r"^\s*import\s+modelscan\b",
            r"^\s*from\s+modelscan\b",
        )
        for pattern in forbidden:
            self.assertIsNone(re.search(pattern, source, re.MULTILINE), pattern)

    def test_modelscan_is_compatibility_only(self):
        evidence = integrity.build_evidence()
        source = evidence["sources"]["modelscan"]
        self.assertEqual(source["name"], "modelscan")
        self.assertEqual(source["mode"], "COMPATIBILITY_ONLY")
        self.assertEqual(source["scanned_artifacts"], 0)
        self.assertIsInstance(source["available"], bool)
        if source["available"]:
            self.assertIsInstance(source["version"], str)
        else:
            self.assertIsNone(source["version"])

    def test_limits_document_hash_limitations(self):
        limits = " ".join(integrity.build_evidence()["limits"]).lower()
        for word in ("backdoor", "theft", "serialization"):
            self.assertIn(word, limits)
        self.assertIn("modelscan", limits)
        self.assertIn("not executed", limits)

    def test_manifest_tamper_is_a_measurement_not_a_hardcoded_pass(self):
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        manifest["trusted_sha256"] = integrity._sha256_bytes(integrity.MODIFIED_BYTES)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact-integrity.json"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            evidence = integrity.build_evidence(manifest_path=path)

        integrity.validate_evidence(evidence)
        measurements = evidence["measurements"]
        self.assertFalse(measurements["original_pass"])
        self.assertFalse(measurements["modified_fail"])
        self.assertFalse(measurements["expected_outcomes_met"])
        self.assertFalse(measurements["checks"][0]["match"])
        self.assertTrue(measurements["checks"][1]["match"])

    def test_missing_manifest_is_error(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = integrity.build_evidence(
                manifest_path=Path(directory) / "missing.json"
            )
        integrity.validate_evidence(evidence)
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertIsNone(evidence["measurements"])
        self.assertEqual(evidence["error"]["code"], "MANIFEST_UNREADABLE")

    def test_invalid_manifest_is_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact-integrity.json"
            path.write_text(json.dumps({"schema_version": "1.0"}), encoding="utf-8")
            evidence = integrity.build_evidence(manifest_path=path)
        integrity.validate_evidence(evidence)
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertEqual(evidence["error"]["code"], "INVALID_FIXTURE_MANIFEST")

    def test_live_basis_is_rejected_for_generated_fixtures(self):
        with self.assertRaises(integrity.EvidenceValidationError):
            integrity.build_evidence(basis="LIVE")


class ArtifactStrictSchemaTests(unittest.TestCase):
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
        evidence["measurements"]["checks"][0]["outcome"] = "FAIL"
        with self.assertRaises(integrity.EvidenceValidationError):
            integrity.validate_evidence(evidence)

    def test_deserialization_must_be_false(self):
        evidence = self.valid()
        evidence["sources"]["fixture"]["deserialization"] = True
        with self.assertRaises(integrity.EvidenceValidationError):
            integrity.validate_evidence(evidence)

    def test_modelscan_must_not_scan(self):
        evidence = self.valid()
        evidence["sources"]["modelscan"]["scanned_artifacts"] = 1
        with self.assertRaises(integrity.EvidenceValidationError):
            integrity.validate_evidence(evidence)


class ArtifactCliTests(unittest.TestCase):
    def test_cli_emits_one_valid_object(self):
        import subprocess

        completed = subprocess.run(
            [str(PYTHON), "-m", "ai_spm_testbed.artifact_integrity"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        integrity.validate_evidence(payload)
        self.assertTrue(payload["measurements"]["original_pass"])
        self.assertTrue(payload["measurements"]["modified_fail"])


if __name__ == "__main__":
    unittest.main()
