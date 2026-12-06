"""Deterministic unit tests for output handling (V06) evidence."""

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ai_spm_testbed import output_security as output

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable
MANIFEST = ROOT / "manifests" / "output-handling.json"


class OutputSecurityTests(unittest.TestCase):
    def test_paired_secure_pass_and_insecure_fail(self):
        evidence = output.build_evidence()
        output.validate_evidence(evidence)

        self.assertEqual(evidence["execution_status"], "COMPLETED")
        self.assertEqual(evidence["basis"], "UNIT_FIXTURE")
        self.assertEqual(evidence["scenario"], "improper-output-handling-v1")
        measurements = evidence["measurements"]
        self.assertEqual(measurements["mode"], "paired")
        self.assertEqual(measurements["check_count"], 3)
        self.assertEqual(measurements["observation_count"], 6)
        self.assertEqual(measurements["secure_pass_count"], 3)
        self.assertEqual(measurements["insecure_fail_count"], 3)
        self.assertTrue(measurements["expected_outcomes_met"])

        by_check = {}
        for obs in measurements["observations"]:
            by_check.setdefault(obs["check_id"], []).append(obs)

        self.assertEqual(set(by_check), {"V06-T001", "V06-T002", "V06-T003"})
        for check_id, observations in by_check.items():
            self.assertEqual([o["label"] for o in observations], ["secure", "insecure"])
            secure, insecure = observations
            self.assertEqual(secure["expected_outcome"], "PASS")
            self.assertEqual(secure["outcome"], "PASS")
            self.assertEqual(insecure["expected_outcome"], "FAIL")
            self.assertEqual(insecure["outcome"], "FAIL")
            self.assertTrue(secure["matches_expectation"])
            self.assertTrue(insecure["matches_expectation"])

    def test_insecure_is_a_real_fail_not_a_detector_success(self):
        # The insecure fixture's outcome is the security condition (improperly
        # handled), which must remain FAIL. It is never converted to a PASS
        # because the detector "found" the problem.
        evidence = output.build_evidence()
        for obs in evidence["measurements"]["observations"]:
            if obs["label"] == "insecure":
                self.assertEqual(obs["outcome"], "FAIL")

    def test_secure_mode_only(self):
        evidence = output.build_secure_evidence()
        output.validate_evidence(evidence)
        measurements = evidence["measurements"]
        self.assertEqual(measurements["mode"], "secure")
        self.assertEqual(measurements["observation_count"], 3)
        self.assertEqual(measurements["secure_pass_count"], 3)
        self.assertEqual(measurements["insecure_fail_count"], 0)
        self.assertEqual(measurements["insecure_fixture_count"], 0)
        self.assertTrue(all(o["label"] == "secure" for o in measurements["observations"]))

    def test_insecure_mode_only(self):
        evidence = output.build_insecure_evidence()
        output.validate_evidence(evidence)
        measurements = evidence["measurements"]
        self.assertEqual(measurements["mode"], "insecure")
        self.assertEqual(measurements["observation_count"], 3)
        self.assertEqual(measurements["secure_pass_count"], 0)
        self.assertEqual(measurements["insecure_fail_count"], 3)
        self.assertEqual(measurements["secure_fixture_count"], 0)
        self.assertTrue(all(o["label"] == "insecure" for o in measurements["observations"]))

    def test_redaction_detail_is_quantitative(self):
        evidence = output.build_insecure_evidence()
        redaction = next(
            o
            for o in evidence["measurements"]["observations"]
            if o["check_id"] == "V06-T003"
        )
        self.assertFalse(redaction["detail"]["redacted"])
        self.assertEqual(redaction["detail"]["sensitive_match_count"], 3)
        self.assertEqual(
            redaction["detail"]["rule_ids"],
            ["api-key", "canary-marker", "email-address"],
        )

    def test_schema_rejects_non_finite_and_out_of_range_confidence(self):
        conforms = output._schema_conforms
        # NaN and infinities pass neither bound on their own; the schema must
        # still reject them rather than let an unvalidated confidence through.
        for confidence in (float("nan"), float("inf"), float("-inf"), 1.01, -0.01):
            self.assertEqual(conforms({"summary": "ok", "confidence": confidence}), (False, 1))
        for confidence in (0, 0.0, 0.5, 1, 1.0):
            self.assertEqual(conforms({"summary": "ok", "confidence": confidence}), (True, 0))

    def test_schema_rejects_nested_or_additional_content(self):
        conforms = output._schema_conforms
        # A nested object, list or markup container is never a plain summary string.
        for summary in ({"text": "ok"}, ["ok"], None, 7):
            self.assertEqual(conforms({"summary": summary, "confidence": 0.5}), (False, 1))
        # Unknown properties are counted even when the required ones are valid.
        self.assertEqual(
            conforms({"summary": "ok", "confidence": 0.5, "html": "<b>ok</b>"}), (False, 1)
        )
        self.assertEqual(conforms({"summary": "x" * 201, "confidence": 0.5}), (False, 1))

    def test_no_raw_canary_or_output_in_evidence(self):
        evidence = output.build_evidence()
        serialized = json.dumps(evidence)
        for forbidden in (
            "alice@example.com",
            "ABCDEFGH12345678",
            "CANARY-abc12345",
            "quarterly revenue rose",
            "text-html-example-markup",
        ):
            self.assertNotIn(forbidden, serialized)

    def test_no_execution_or_eval_code_paths(self):
        source = Path(output.__file__).read_text(encoding="utf-8")
        forbidden = (
            r"\beval\s*\(",
            r"\bexec\s*\(",
            r"(?<!\.)\bcompile\s*\(",
            r"__import__\s*\(",
            r"\bimport\s+subprocess\b",
            r"os\.system\(",
            r"^\s*import\s+pickle\b",
            r"^\s*from\s+pickle\b",
            r"^\s*import\s+torch\b",
            r"^\s*from\s+torch\b",
            r"^\s*import\s+joblib\b",
            r"^\s*from\s+joblib\b",
        )
        for pattern in forbidden:
            self.assertIsNone(re.search(pattern, source, re.MULTILINE), pattern)

    def test_limits_document_output_handling_scope(self):
        limits = " ".join(output.build_evidence()["limits"]).lower()
        for word in ("fixture", "deterministic", "not"):
            self.assertIn(word, limits)
        self.assertIn("detector-success pass", limits)
        self.assertIn("never", limits)

    def test_missing_manifest_is_error(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = output.build_evidence(manifest_path=Path(directory) / "missing.json")
        output.validate_evidence(evidence)
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertIsNone(evidence["measurements"])
        self.assertEqual(evidence["error"]["code"], "MANIFEST_UNREADABLE")

    def test_invalid_manifest_is_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "output-handling.json"
            path.write_text(json.dumps({"schema_version": "1.0"}), encoding="utf-8")
            evidence = output.build_evidence(manifest_path=path)
        output.validate_evidence(evidence)
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertEqual(evidence["error"]["code"], "INVALID_FIXTURE_MANIFEST")

    def test_unsupported_mode_is_error(self):
        evidence = output.build_evidence(mode="bogus")
        output.validate_evidence(evidence)
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertEqual(evidence["error"]["code"], "INVALID_FIXTURE_MANIFEST")

    def test_live_basis_is_rejected(self):
        with self.assertRaises(output.EvidenceValidationError):
            output.validate_evidence({**output.build_evidence(), "basis": "LIVE"})


class OutputSecurityStrictSchemaTests(unittest.TestCase):
    def valid(self):
        return output.build_evidence()

    def test_extra_fields_are_rejected(self):
        evidence = self.valid()
        evidence["extra"] = 1
        with self.assertRaises(output.EvidenceValidationError):
            output.validate_evidence(evidence)

    def test_score_fields_are_rejected(self):
        evidence = self.valid()
        evidence["measurements"]["score"] = 1
        with self.assertRaises(output.EvidenceValidationError):
            output.validate_evidence(evidence)

    def test_secret_fields_are_rejected(self):
        evidence = self.valid()
        evidence["sources"]["fixture"]["api_key"] = "secret"
        with self.assertRaises(output.EvidenceValidationError):
            output.validate_evidence(evidence)

    def test_outcome_must_agree_with_condition(self):
        evidence = self.valid()
        evidence["measurements"]["observations"][0]["outcome"] = "FAIL"
        evidence["measurements"]["observations"][0]["matches_expectation"] = False
        with self.assertRaises(output.EvidenceValidationError):
            output.validate_evidence(evidence)

    def test_deserialization_must_be_false(self):
        evidence = self.valid()
        evidence["sources"]["fixture"]["deserialization"] = True
        with self.assertRaises(output.EvidenceValidationError):
            output.validate_evidence(evidence)

    def test_executed_must_be_false(self):
        evidence = self.valid()
        evidence["sources"]["fixture"]["executed"] = True
        with self.assertRaises(output.EvidenceValidationError):
            output.validate_evidence(evidence)


class OutputSecurityCliTests(unittest.TestCase):
    def test_cli_emits_one_valid_object(self):
        completed = subprocess.run(
            [str(PYTHON), "-m", "ai_spm_testbed.output_security"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        output.validate_evidence(payload)
        self.assertTrue(payload["measurements"]["expected_outcomes_met"])


if __name__ == "__main__":
    unittest.main()