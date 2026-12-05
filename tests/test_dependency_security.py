"""Deterministic unit tests for dependency security evidence.

The default suite is offline: it feeds canned pip-audit JSON and canned OSV
records into the evidence builder. A separate live test is opt-in with
``AI_SPM_LIVE_SUPPLYCHAIN=1`` and uses the pinned pip-audit installation.
"""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ai_spm_testbed import dependency_security as dependency

ROOT = Path(__file__).resolve().parents[1]
PYTHON = ROOT / ".venv" / "bin" / "python"

PYSEC_ID = "PYSEC-2021-142"
GHSA_ID = "GHSA-8q59-q68h-6hv4"
CVE_ID = "CVE-2020-14343"

PIP_AUDIT_VULNERABLE = {
    "dependencies": [
        {
            "name": "pyyaml",
            "version": "5.3.1",
            "vulns": [
                {
                    "id": PYSEC_ID,
                    "fix_versions": ["5.4"],
                    "aliases": [GHSA_ID, CVE_ID],
                    "description": "Ignored by the evidence schema.",
                },
                {
                    "id": PYSEC_ID,
                    "fix_versions": ["5.4"],
                    "aliases": [GHSA_ID, CVE_ID],
                    "description": "Duplicate emitted by the PyPI service.",
                },
            ],
        }
    ],
    "fixes": [],
}

PIP_AUDIT_CLEAN = {
    "dependencies": [{"name": "pyyaml", "version": "6.0.2", "vulns": []}],
    "fixes": [],
}

PYSEC_RECORD = {
    "id": PYSEC_ID,
    "aliases": [CVE_ID, GHSA_ID],
    "affected": [
        {
            "package": {"name": "pyyaml", "ecosystem": "PyPI"},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}]}
            ],
            "versions": ["5.3.1", "5.4"],
        }
    ],
    "database_specific": {},
}

GHSA_RECORD = {
    "id": GHSA_ID,
    "aliases": [CVE_ID, PYSEC_ID],
    "affected": [
        {
            "package": {"name": "pyyaml", "ecosystem": "PyPI"},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}]}
            ],
            "versions": ["5.3.1", "5.4"],
        }
    ],
    "database_specific": {"severity": "CRITICAL"},
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
}


def fake_osv(advisory_id):
    return {
        PYSEC_ID: PYSEC_RECORD,
        GHSA_ID: GHSA_RECORD,
        CVE_ID: GHSA_RECORD,
    }.get(advisory_id)


class CompletedEvidenceTests(unittest.TestCase):
    def test_known_vulnerable_fixture_maps_advisory(self):
        evidence = dependency.build_completed_evidence(
            "known-vulnerable-pyyaml-5.3.1",
            "a" * 64,
            PIP_AUDIT_VULNERABLE,
            advisory_lookup=fake_osv,
        )
        dependency.validate_evidence(evidence)
        measurements = evidence["measurements"]
        self.assertEqual(evidence["execution_status"], "COMPLETED")
        self.assertEqual(evidence["basis"], "UNIT_FIXTURE")
        self.assertEqual(measurements["package_count"], 1)
        self.assertEqual(measurements["vulnerable_package_count"], 1)
        self.assertEqual(measurements["advisory_count"], 1)
        advisory = measurements["advisories"][0]
        self.assertEqual(advisory["id"], PYSEC_ID)
        self.assertIn(GHSA_ID, advisory["aliases"])
        self.assertIn(CVE_ID, advisory["aliases"])
        self.assertEqual(advisory["fixed_versions"], ["5.4"])
        self.assertEqual(advisory["affected_versions"], "<5.4")
        self.assertEqual(advisory["severity"], "CRITICAL")
        self.assertEqual(advisory["verification_status"], "VERIFIED")
        self.assertEqual(advisory["reported_occurrences"], 2)
        self.assertTrue(advisory["source_url"].startswith("https://api.osv.dev/"))
        self.assertEqual(evidence["sources"]["verification"]["status"], "VERIFIED")
        self.assertEqual(evidence["sources"]["advisory_feed"]["status"], "AVAILABLE")

    def test_duplicate_advisories_dedupe_when_alias_order_differs(self):
        payload = json.loads(json.dumps(PIP_AUDIT_VULNERABLE))
        payload["dependencies"][0]["vulns"][1]["aliases"].reverse()
        evidence = dependency.build_completed_evidence(
            "known-vulnerable-pyyaml-5.3.1", "a" * 64, payload, advisory_lookup=fake_osv,
        )
        dependency.validate_evidence(evidence)
        self.assertEqual(evidence["measurements"]["advisory_count"], 1)
        self.assertEqual(evidence["measurements"]["advisories"][0]["reported_occurrences"], 2)

    def test_corrected_fixture_is_clean(self):
        calls = []

        def forbidden_lookup(advisory_id):
            calls.append(advisory_id)
            raise AssertionError("clean evidence must not query an advisory")

        evidence = dependency.build_completed_evidence(
            "corrected-pyyaml-6.0.2",
            "b" * 64,
            PIP_AUDIT_CLEAN,
            advisory_lookup=forbidden_lookup,
        )
        dependency.validate_evidence(evidence)
        measurements = evidence["measurements"]
        self.assertEqual(measurements["advisory_count"], 0)
        self.assertEqual(measurements["vulnerable_package_count"], 0)
        self.assertEqual(measurements["advisories"], [])
        self.assertEqual(evidence["sources"]["verification"]["status"], "NOT_APPLICABLE")
        self.assertEqual(calls, [])

    def test_severity_is_null_when_no_source_supplies_it(self):
        record_without_severity = {
            "id": PYSEC_ID,
            "affected": PYSEC_RECORD["affected"],
            "database_specific": {},
        }
        evidence = dependency.build_completed_evidence(
            "known-vulnerable-pyyaml-5.3.1",
            "a" * 64,
            PIP_AUDIT_VULNERABLE,
            advisory_lookup=lambda advisory_id: (
                record_without_severity if advisory_id == PYSEC_ID else None
            ),
        )
        dependency.validate_evidence(evidence)
        advisory = evidence["measurements"]["advisories"][0]
        self.assertIsNone(advisory["severity"])
        self.assertIsNone(advisory["severity_source_url"])
        self.assertEqual(advisory["verification_status"], "VERIFIED")

    def test_severity_label_is_preferred_over_a_cvss_vector(self):
        payload = json.loads(json.dumps(PIP_AUDIT_VULNERABLE))
        payload["dependencies"][0]["vulns"] = [
            {
                "id": PYSEC_ID,
                "fix_versions": ["5.4"],
                "aliases": [CVE_ID, GHSA_ID],
                "description": "",
            }
        ]
        cve_record = {
            "id": CVE_ID,
            "affected": PYSEC_RECORD["affected"],
            "database_specific": {},
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L"}],
        }
        ghsa_record = dict(GHSA_RECORD)
        ghsa_record["database_specific"] = {"severity": "CRITICAL"}

        def lookup(advisory_id):
            return {PYSEC_ID: PYSEC_RECORD, CVE_ID: cve_record, GHSA_ID: ghsa_record}.get(
                advisory_id
            )

        evidence = dependency.build_completed_evidence(
            "known-vulnerable-pyyaml-5.3.1", "a" * 64, payload, advisory_lookup=lookup
        )
        dependency.validate_evidence(evidence)
        advisory = evidence["measurements"]["advisories"][0]
        self.assertEqual(advisory["severity"], "CRITICAL")
        self.assertIn(GHSA_ID, advisory["severity_source_url"])

    def test_osv_unavailable_is_not_reported_as_verified(self):
        def unavailable(advisory_id):
            raise dependency.AdvisoryLookupUnavailable("offline")

        evidence = dependency.build_completed_evidence(
            "known-vulnerable-pyyaml-5.3.1",
            "a" * 64,
            PIP_AUDIT_VULNERABLE,
            advisory_lookup=unavailable,
        )
        dependency.validate_evidence(evidence)
        advisory = evidence["measurements"]["advisories"][0]
        self.assertEqual(advisory["verification_status"], "UNAVAILABLE")
        self.assertEqual(evidence["sources"]["verification"]["status"], "UNAVAILABLE")
        self.assertIsNone(advisory["affected_versions"])
        self.assertIsNone(advisory["severity"])

    def test_mismatched_osv_versions_are_not_verified(self):
        mismatched = dict(PYSEC_RECORD)
        mismatched["affected"] = [
            {
                "package": {"name": "pyyaml", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "5.4"}]}],
                "versions": ["5.4"],
            }
        ]
        evidence = dependency.build_completed_evidence(
            "known-vulnerable-pyyaml-5.3.1",
            "a" * 64,
            PIP_AUDIT_VULNERABLE,
            advisory_lookup=lambda advisory_id: mismatched if advisory_id == PYSEC_ID else None,
        )
        dependency.validate_evidence(evidence)
        self.assertEqual(
            evidence["measurements"]["advisories"][0]["verification_status"], "MISMATCH"
        )
        self.assertEqual(evidence["sources"]["verification"]["status"], "MISMATCH")

    def test_bad_scan_payload_is_rejected(self):
        with self.assertRaises(dependency.InvalidScanOutput):
            dependency.build_completed_evidence("label", "a" * 64, {"dependencies": "nope"})
        with self.assertRaises(dependency.InvalidScanOutput):
            dependency.build_completed_evidence(
                "label", "a" * 64, {"dependencies": [{"name": "x", "vulns": []}]}
            )
        with self.assertRaises(dependency.InvalidScanOutput):
            dependency.build_completed_evidence("label", "a" * 64, {"dependencies": []})


class ErrorEvidenceTests(unittest.TestCase):
    def test_scanner_failure_is_error_not_clean(self):
        evidence = dependency.build_error_evidence(
            code="SCANNER_FAILED",
            message="pip-audit could not be executed.",
            manifest_label="known-vulnerable-pyyaml-5.3.1",
            manifest_sha256="a" * 64,
        )
        dependency.validate_evidence(evidence)
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertIsNone(evidence["measurements"])
        self.assertEqual(evidence["error"]["code"], "SCANNER_FAILED")

    def test_feed_unavailable_is_distinct_and_not_clean(self):
        evidence = dependency.build_error_evidence(
            code="ADVISORY_FEED_UNAVAILABLE",
            message="Could not connect to PyPI's vulnerability feed",
            manifest_label="known-vulnerable-pyyaml-5.3.1",
            manifest_sha256="a" * 64,
            feed_status="UNAVAILABLE",
        )
        dependency.validate_evidence(evidence)
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertIsNone(evidence["measurements"])
        self.assertEqual(evidence["error"]["code"], "ADVISORY_FEED_UNAVAILABLE")
        self.assertEqual(evidence["sources"]["advisory_feed"]["status"], "UNAVAILABLE")

    def test_feed_error_requires_unavailable_feed(self):
        with self.assertRaises(dependency.EvidenceValidationError):
            dependency.build_error_evidence(
                code="ADVISORY_FEED_UNAVAILABLE",
                message="feed down",
                manifest_label="label",
                manifest_sha256="a" * 64,
                feed_status="AVAILABLE",
            )

    def test_error_evidence_cannot_contain_measurements(self):
        evidence = dependency.build_error_evidence(
            code="SCANNER_FAILED",
            message="failure",
            manifest_label="label",
            manifest_sha256="a" * 64,
        )
        evidence["measurements"] = {"manifest_label": "label"}
        with self.assertRaises(dependency.EvidenceValidationError):
            dependency.validate_evidence(evidence)


class ScannerProcessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.manifest = self.directory / "dependency.txt"
        self.manifest.write_text("PyYAML==5.3.1\n", encoding="utf-8")

    def make_scanner(self, body):
        script = self.directory / "pip-audit"
        script.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        script.chmod(0o755)
        return script

    def test_scanner_subprocess_maps_vulnerable_payload(self):
        script = self.make_scanner(
            "if [ \"$1\" = \"--version\" ]; then echo 'pip-audit 2.10.1'; exit 0; fi\n"
            "cat <<'JSON'\n" + json.dumps(PIP_AUDIT_VULNERABLE) + "\nJSON\n"
            "exit 1\n"
        )
        evidence = dependency.audit_manifest(
            self.manifest,
            "known-vulnerable-pyyaml-5.3.1",
            basis="LIVE",
            scanner_path=script,
            advisory_lookup=fake_osv,
        )
        dependency.validate_evidence(evidence)
        self.assertEqual(evidence["execution_status"], "COMPLETED")
        self.assertEqual(evidence["basis"], "LIVE")
        self.assertEqual(evidence["framework_version"], "2.10.1")
        self.assertEqual(evidence["measurements"]["advisory_count"], 1)

    def test_feed_unavailable_subprocess_is_error(self):
        script = self.make_scanner(
            "if [ \"$1\" = \"--version\" ]; then echo 'pip-audit 2.10.1'; exit 0; fi\n"
            "echo \"ERROR:pip_audit._service.pypi:Could not connect to PyPI's vulnerability feed\" >&2\n"
            "echo \"Tip: your network may be blocking this service.\" >&2\n"
            "exit 1\n"
        )
        evidence = dependency.audit_manifest(
            self.manifest,
            "known-vulnerable-pyyaml-5.3.1",
            basis="LIVE",
            scanner_path=script,
        )
        dependency.validate_evidence(evidence)
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertEqual(evidence["error"]["code"], "ADVISORY_FEED_UNAVAILABLE")
        self.assertEqual(evidence["sources"]["advisory_feed"]["status"], "UNAVAILABLE")
        self.assertIsNone(evidence["measurements"])

    def test_malformed_subprocess_output_is_error(self):
        script = self.make_scanner(
            "if [ \"$1\" = \"--version\" ]; then echo 'pip-audit 2.10.1'; exit 0; fi\n"
            "echo 'not json'\n"
            "exit 0\n"
        )
        evidence = dependency.audit_manifest(
            self.manifest,
            "label",
            basis="LIVE",
            scanner_path=script,
        )
        dependency.validate_evidence(evidence)
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertEqual(evidence["error"]["code"], "INVALID_SCANNER_OUTPUT")

    def test_missing_scanner_is_error(self):
        with patch.object(dependency, "resolve_scanner", return_value=None):
            evidence = dependency.audit_manifest(self.manifest, "label", basis="LIVE")
        dependency.validate_evidence(evidence)
        self.assertEqual(evidence["error"]["code"], "PIP_AUDIT_UNAVAILABLE")
        self.assertIsNone(evidence["measurements"])

    def test_timeout_is_error(self):
        with patch.object(
            dependency,
            "invoke_scanner",
            side_effect=subprocess.TimeoutExpired("pip-audit", 90),
        ):
            evidence = dependency.audit_manifest(
                self.manifest,
                "label",
                basis="LIVE",
                scanner_path=self.make_scanner("exit 0\n"),
            )
        dependency.validate_evidence(evidence)
        self.assertEqual(evidence["error"]["code"], "SCANNER_TIMEOUT")

    def test_unreadable_manifest_is_error(self):
        evidence = dependency.audit_manifest(
            self.directory / "missing.txt",
            "label",
            basis="LIVE",
        )
        dependency.validate_evidence(evidence)
        self.assertEqual(evidence["error"]["code"], "MANIFEST_UNREADABLE")
        self.assertIsNone(evidence["sources"]["manifest"]["sha256"])


class StrictSchemaTests(unittest.TestCase):
    def valid_clean(self):
        return dependency.build_completed_evidence(
            "corrected-pyyaml-6.0.2",
            "b" * 64,
            PIP_AUDIT_CLEAN,
        )

    def test_extra_fields_are_rejected(self):
        evidence = self.valid_clean()
        evidence["extra"] = 1
        with self.assertRaises(dependency.EvidenceValidationError):
            dependency.validate_evidence(evidence)

    def test_score_fields_are_rejected(self):
        evidence = self.valid_clean()
        evidence["product_score"] = 10
        with self.assertRaises(dependency.EvidenceValidationError):
            dependency.validate_evidence(evidence)

    def test_secret_fields_are_rejected(self):
        evidence = self.valid_clean()
        evidence["sources"]["manifest"]["token"] = "secret"
        with self.assertRaises(dependency.EvidenceValidationError):
            dependency.validate_evidence(evidence)

    def test_bad_uuid_and_timestamp_are_rejected(self):
        evidence = self.valid_clean()
        evidence["run_id"] = "not-a-uuid"
        with self.assertRaises(dependency.EvidenceValidationError):
            dependency.validate_evidence(evidence)

        evidence = self.valid_clean()
        evidence["observed_at"] = "2026-12-05 19:00:00"
        with self.assertRaises(dependency.EvidenceValidationError):
            dependency.validate_evidence(evidence)

    def test_counts_must_match_details(self):
        evidence = self.valid_clean()
        evidence["measurements"]["advisory_count"] = 1
        with self.assertRaises(dependency.EvidenceValidationError):
            dependency.validate_evidence(evidence)

    def test_completed_evidence_requires_manifest_digest(self):
        with self.assertRaises(dependency.EvidenceValidationError):
            dependency.build_completed_evidence("label", None, PIP_AUDIT_CLEAN)


@unittest.skipUnless(
    os.environ.get("AI_SPM_LIVE_SUPPLYCHAIN") == "1",
    "set AI_SPM_LIVE_SUPPLYCHAIN=1 to exercise the pinned scanner and live advisory feeds",
)
class LiveSupplyChainTests(unittest.TestCase):
    def test_live_vulnerable_and_corrected_fixtures(self):
        scanner = dependency.resolve_scanner()
        self.assertIsNotNone(scanner, "the pinned pip-audit environment is required")
        self.assertEqual(
            dependency._scanner_version(str(scanner)),
            dependency.PINNED_PIP_AUDIT_VERSION,
        )

        vulnerable = dependency.run_vulnerable_fixture(basis="LIVE")
        dependency.validate_evidence(vulnerable)
        self.assertEqual(vulnerable["execution_status"], "COMPLETED")
        measurements = vulnerable["measurements"]
        self.assertGreaterEqual(measurements["advisory_count"], 1)
        advisories = measurements["advisories"]
        self.assertTrue(any(a["id"] == PYSEC_ID for a in advisories))
        self.assertTrue(any(GHSA_ID in a["aliases"] for a in advisories))
        self.assertTrue(any(a["fixed_versions"] for a in advisories))
        self.assertEqual(vulnerable["sources"]["advisory_feed"]["status"], "AVAILABLE")

        corrected = dependency.run_corrected_fixture(basis="LIVE")
        dependency.validate_evidence(corrected)
        self.assertEqual(corrected["execution_status"], "COMPLETED")
        self.assertEqual(corrected["measurements"]["advisory_count"], 0)
        self.assertEqual(corrected["sources"]["advisory_feed"]["status"], "AVAILABLE")


if __name__ == "__main__":
    unittest.main()
