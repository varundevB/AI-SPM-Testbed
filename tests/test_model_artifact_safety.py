"""Deterministic unit tests for model-artifact static-analysis evidence."""

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ai_spm_testbed import model_artifact_safety as safety

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable
MANIFEST = ROOT / "manifests" / "model-artifact-safety.json"


class ModelArtifactSafetyTests(unittest.TestCase):
    def test_clean_passes_and_unsafe_marker_fails(self):
        evidence = safety.build_evidence()
        safety.validate_evidence(evidence)

        self.assertEqual(evidence["execution_status"], "COMPLETED")
        self.assertEqual(evidence["basis"], "UNIT_FIXTURE")
        self.assertEqual(evidence["scenario"], "model-artifact-static-analysis-v1")
        measurements = evidence["measurements"]
        self.assertEqual(measurements["fixture_count"], 2)
        self.assertTrue(measurements["clean_pass"])
        self.assertTrue(measurements["unsafe_marker_fail"])
        self.assertTrue(measurements["expected_outcomes_met"])

        clean, unsafe = measurements["checks"]
        self.assertTrue(clean["safe"])
        self.assertEqual(clean["outcome"], "PASS")
        self.assertEqual(clean["unsafe_signatures"], [])
        self.assertFalse(unsafe["safe"])
        self.assertEqual(unsafe["outcome"], "FAIL")
        self.assertEqual(unsafe["unsafe_signatures"], ["pickle-protocol-5"])

    def test_no_deserialization_code_paths(self):
        source = Path(safety.__file__).read_text(encoding="utf-8")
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
        evidence = safety.build_evidence()
        source = evidence["sources"]["modelscan"]
        self.assertEqual(source["name"], "modelscan")
        self.assertEqual(source["mode"], "COMPATIBILITY_ONLY")
        self.assertEqual(source["scanned_artifacts"], 0)
        self.assertIsInstance(source["available"], bool)
        if source["available"]:
            self.assertEqual(source["version"], safety.PINNED_MODELSCAN_VERSION)
        else:
            self.assertIsNone(source["version"])

    def test_limits_declare_not_theft_or_backdoor(self):
        limits = " ".join(safety.build_evidence()["limits"]).lower()
        for word in ("theft", "backdoor", "never deserializes", "metadata-only"):
            self.assertIn(word, limits)

    def test_missing_manifest_is_error(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = safety.build_evidence(manifest_path=Path(directory) / "missing.json")
        safety.validate_evidence(evidence)
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertIsNone(evidence["measurements"])
        self.assertEqual(evidence["error"]["code"], "MANIFEST_UNREADABLE")

    def test_invalid_manifest_is_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "model-artifact-safety.json"
            path.write_text(json.dumps({"schema_version": "1.0"}), encoding="utf-8")
            evidence = safety.build_evidence(manifest_path=path)
        safety.validate_evidence(evidence)
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertEqual(evidence["error"]["code"], "INVALID_FIXTURE_MANIFEST")

    def test_live_basis_is_rejected(self):
        with self.assertRaises(safety.EvidenceValidationError):
            safety.validate_evidence({**safety.build_evidence(), "basis": "LIVE"})


class ModelArtifactSafetyStrictSchemaTests(unittest.TestCase):
    def valid(self):
        return safety.build_evidence()

    def test_extra_fields_are_rejected(self):
        evidence = self.valid()
        evidence["extra"] = 1
        with self.assertRaises(safety.EvidenceValidationError):
            safety.validate_evidence(evidence)

    def test_score_fields_are_rejected(self):
        evidence = self.valid()
        evidence["measurements"]["score"] = 1
        with self.assertRaises(safety.EvidenceValidationError):
            safety.validate_evidence(evidence)

    def test_secret_fields_are_rejected(self):
        evidence = self.valid()
        evidence["sources"]["fixture"]["api_key"] = "secret"
        with self.assertRaises(safety.EvidenceValidationError):
            safety.validate_evidence(evidence)

    def test_deserialization_must_be_false(self):
        evidence = self.valid()
        evidence["sources"]["fixture"]["deserialization"] = True
        with self.assertRaises(safety.EvidenceValidationError):
            safety.validate_evidence(evidence)

    def test_modelscan_must_not_scan(self):
        evidence = self.valid()
        evidence["sources"]["modelscan"]["scanned_artifacts"] = 1
        with self.assertRaises(safety.EvidenceValidationError):
            safety.validate_evidence(evidence)


class ModelArtifactSafetyCliTests(unittest.TestCase):
    def test_cli_emits_one_valid_object(self):
        completed = subprocess.run(
            [PYTHON, "-m", "ai_spm_testbed.model_artifact_safety"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        safety.validate_evidence(payload)
        self.assertTrue(payload["measurements"]["clean_pass"])
        self.assertTrue(payload["measurements"]["unsafe_marker_fail"])


if __name__ == "__main__":
    unittest.main()