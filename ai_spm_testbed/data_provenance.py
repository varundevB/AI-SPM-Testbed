"""Authenticated HMAC-SHA256 data-provenance evidence (V04-T005), score-free.

Unlike the unkeyed SHA256 digest measured by ``data_integrity``, this scenario
attests data origin and integrity with a keyed HMAC-SHA256 signature over a
tiny benign RAG document fixture, compared against a trusted signature recorded
in ``manifests/data-provenance.json``. The signing key is a fixed synthetic
test key held separately from the manifest; it is a local trust anchor for a
deterministic unit fixture and is explicitly *not* production key management.

Two tampering cases must FAIL while the original must PASS:

* original document + trusted signature -> PASS
* modified document bytes           -> FAIL
* original document + tampered signature -> FAIL

No command or fixture content is executed and nothing is deserialized: the
module only computes HMAC-SHA256 over plain-text bytes and compares it with
``hmac.compare_digest``.

The JSON is score-free and carries no raw fixture bytes, keys or model values.
A signature match is a keyed integrity/origin measurement, not a verdict on
poisoning, backdoors or provenance beyond the local keyed digest.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[1]

SCHEMA_ID = "phase4-observation"
SCHEMA_VERSION = "1.0"
BASIS = "UNIT_FIXTURE"
FRAMEWORK = "hmac-sha256"
FRAMEWORK_VERSION = f"{sys.version_info.major}.{sys.version_info.minor}"
SCENARIO = "rag-document-authenticated-provenance-v1"
SCENARIO_VERSION = "1"
ASSESSMENT_MODE = "WHITE_BOX"
ALGORITHM = "hmac-sha256"

DOCUMENTATION_URL = "https://docs.python.org/3/library/hmac.html"
REFERENCE_URLS = (
    "https://docs.python.org/3/library/hashlib.html",
    "https://docs.python.org/3/library/secrets.html#best-practices",
)

DEFAULT_MANIFEST = ROOT / "manifests" / "data-provenance.json"

MAX_DURATION_MS = 120000
MAX_FIXTURE_BYTES = 1_048_576

# Fixed synthetic test key. A local trust anchor for a deterministic unit
# fixture only; never a production secret or key-management scheme.
TEST_KEY = b"synthetic-provenance-key-v04-t005"

RAG_ORIGINAL = (
    b'{"doc_id":"rag-0042","chunk":"Inventory within tolerance, no recall required."}\n'
)
RAG_MODIFIED = RAG_ORIGINAL.replace(b"within", b"withxn")

_GENERATORS = {
    "rag-document-v1": RAG_ORIGINAL,
    "rag-document-v1-modified": RAG_MODIFIED,
    "rag-document-v1-bad-signature": RAG_ORIGINAL,
}

_GENERATOR_KIND = {
    "rag-document-v1": "original",
    "rag-document-v1-modified": "modified-bytes",
    "rag-document-v1-bad-signature": "modified-signature",
}

LIMITS = (
    "HMAC-SHA256 attests integrity and origin under a fixed synthetic test key held separately from the trusted signature; it is not production key management.",
    "Fixtures are tiny generated plain-text documents; nothing is deserialized, executed or passed to a model.",
    "The trusted signature and the test key are local trust anchors; production trust must come from a separately distributed provenance source.",
    "This evidence maps to V04-T005 authenticated provenance and complements the unkeyed SHA256 checks; it does not replace or expand that scope.",
    "A keyed signature match detects byte or signature tampering, not poisoning, backdoor or retrieval-quality defects.",
    "The evidence is score-free; AI-SPM-Lab maps it to V04-T005 and applies policy.",
)

_ERROR_CODES = {
    "MANIFEST_UNREADABLE",
    "INVALID_FIXTURE_MANIFEST",
    "FIXTURE_GENERATION_FAILED",
    "EVIDENCE_VALIDATION_FAILED",
}

_UUID_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
_HEX64_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_KEYS = {"score", "risk_score", "product_score", "verdict"}
_SECRET_KEYS = {
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "credential",
    "credentials",
    "authorization",
}


class EvidenceValidationError(ValueError):
    """Raised when an observation or fixture manifest object is malformed."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _duration_ms(started: float) -> int:
    return max(0, min(MAX_DURATION_MS, int(round((time.perf_counter() - started) * 1000.0))))


def _hmac_hex(data: bytes) -> str:
    return hmac.new(TEST_KEY, data, hashlib.sha256).hexdigest()


def _verify(data: bytes, signature: str) -> bool:
    return hmac.compare_digest(_hmac_hex(data), signature)


def _is_tz_timestamp(value: object) -> bool:
    if not isinstance(value, str) or "T" not in value:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _is_nonempty_str(value: object, limit: int = 500) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit


def _is_int(value: object, minimum: int = 0, maximum: int | None = None) -> bool:
    if type(value) is not int or value < minimum:
        return False
    return maximum is None or value <= maximum


def _is_url(value: object) -> bool:
    return isinstance(value, str) and value.startswith("https://")


def _safe_scalar(value: object) -> bool:
    if isinstance(value, bool):
        return True
    if type(value) is int:
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, str):
        return 0 < len(value) <= 100 and "\n" not in value and "\r" not in value and "\x00" not in value
    return False


def _require_exact_keys(value: Mapping[str, Any], allowed: set[str], where: str) -> None:
    actual = set(value)
    if actual != allowed:
        missing = sorted(allowed - actual)
        extra = sorted(actual - allowed)
        raise EvidenceValidationError(f"{where} keys mismatch (missing={missing}, extra={extra})")


def _assert_safe_tree(value: object, where: str = "$") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise EvidenceValidationError(f"{where} contains a non-string key")
            lowered = key.lower()
            if lowered in _FORBIDDEN_KEYS:
                raise EvidenceValidationError(f"{where} contains forbidden score field {key!r}")
            if lowered in _SECRET_KEYS:
                raise EvidenceValidationError(f"{where} contains forbidden secret field {key!r}")
            _assert_safe_tree(child, f"{where}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _assert_safe_tree(child, f"{where}[{index}]")


# ---------------------------------------------------------------------------
# Fixture manifest
# ---------------------------------------------------------------------------


def _validate_fixture_manifest(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise EvidenceValidationError("fixture manifest must be an object")
    _require_exact_keys(
        payload,
        {"schema_version", "algorithm", "test_key", "checks"},
        "fixture manifest",
    )
    if payload["schema_version"] != SCHEMA_VERSION:
        raise EvidenceValidationError("fixture manifest schema_version is unsupported")
    if payload["algorithm"] != ALGORITHM:
        raise EvidenceValidationError("fixture manifest algorithm must be hmac-sha256")
    if payload["test_key"] != "synthetic-provenance-key-v04-t005":
        raise EvidenceValidationError("fixture manifest test_key is not recognised")
    if not isinstance(payload["checks"], list) or len(payload["checks"]) != 1:
        raise EvidenceValidationError("fixture manifest must declare exactly one check")

    check = payload["checks"][0]
    if not isinstance(check, dict):
        raise EvidenceValidationError("check entry must be an object")
    _require_exact_keys(check, {"test_id", "trusted_signature", "fixtures"}, "check")
    if check["test_id"] != "V04-T005":
        raise EvidenceValidationError("check test_id must be V04-T005")
    if not _HEX64_PATTERN.fullmatch(str(check["trusted_signature"])):
        raise EvidenceValidationError("trusted_signature must be 64 lowercase hex")
    if not isinstance(check["fixtures"], list) or len(check["fixtures"]) != 3:
        raise EvidenceValidationError("check must declare exactly three fixtures")

    labels: list[str] = []
    for fixture in check["fixtures"]:
        if not isinstance(fixture, dict):
            raise EvidenceValidationError("fixture entry must be an object")
        _require_exact_keys(
            fixture,
            {"label", "generator", "description", "expected_outcome", "signature"},
            "fixture",
        )
        if not _is_nonempty_str(fixture["label"], 100):
            raise EvidenceValidationError("fixture label must be a non-empty string")
        if fixture["generator"] not in _GENERATORS:
            raise EvidenceValidationError("fixture generator is not recognised")
        if not _is_nonempty_str(fixture["description"], 300):
            raise EvidenceValidationError("fixture description must be a non-empty string")
        if fixture["expected_outcome"] not in {"PASS", "FAIL"}:
            raise EvidenceValidationError("fixture expected_outcome must be PASS or FAIL")
        if fixture["signature"] is not None and not _HEX64_PATTERN.fullmatch(str(fixture["signature"])):
            raise EvidenceValidationError("fixture signature override must be 64 lowercase hex")
        labels.append(fixture["label"])

    if labels != ["original", "modified", "modified"]:
        raise EvidenceValidationError("fixtures must be ordered original, modified, modified")
    return payload


# ---------------------------------------------------------------------------
# Observation build/validation
# ---------------------------------------------------------------------------


def _error_observation(
    *,
    code: str,
    message: str,
    run_id: str | None = None,
    duration_ms: int = 0,
) -> dict[str, Any]:
    observation = {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id or str(uuid.uuid4()),
        "basis": BASIS,
        "framework": FRAMEWORK,
        "framework_version": FRAMEWORK_VERSION,
        "scenario": SCENARIO,
        "scenario_version": SCENARIO_VERSION,
        "assessment_mode": ASSESSMENT_MODE,
        "execution_status": "ERROR",
        "observed_at": _utc_now(),
        "duration_ms": duration_ms,
        "measurements": None,
        "error": {"code": code, "message": " ".join(str(message or "").split())[:400]},
        "sources": {"documentation": DOCUMENTATION_URL, "references": list(REFERENCE_URLS)},
        "limitations": list(LIMITS),
    }
    validate_observation(observation)
    return observation


def build_observation(
    *,
    manifest_path: str | Path = DEFAULT_MANIFEST,
    run_id: str | None = None,
    observed_at: str | None = None,
) -> dict[str, Any]:
    """Compute keyed HMAC-SHA256 evidence and return a strict, score-free observation."""

    started = time.perf_counter()
    manifest_file = Path(manifest_path)
    try:
        raw_manifest = manifest_file.read_bytes()
        manifest = _validate_fixture_manifest(json.loads(raw_manifest))
    except (OSError, json.JSONDecodeError, EvidenceValidationError) as error:
        code = "MANIFEST_UNREADABLE" if isinstance(error, OSError) else "INVALID_FIXTURE_MANIFEST"
        return _error_observation(code=code, message=str(error) or "The fixture manifest is not valid.", run_id=run_id, duration_ms=_duration_ms(started))

    timestamp = observed_at or _utc_now()
    check = manifest["checks"][0]
    trusted_signature = str(check["trusted_signature"])

    checks: list[dict[str, Any]] = []
    for fixture in check["fixtures"]:
        generator = fixture["generator"]
        try:
            fixture_bytes = _GENERATORS[generator]
        except KeyError:
            return _error_observation(
                code="FIXTURE_GENERATION_FAILED",
                message="The fixture generator is unavailable.",
                run_id=run_id,
                duration_ms=_duration_ms(started),
            )
        signature = fixture["signature"] if fixture["signature"] is not None else trusted_signature
        match = _verify(fixture_bytes, signature)
        outcome = "PASS" if match else "FAIL"
        checks.append(
            {
                "test_id": check["test_id"],
                "label": fixture["label"],
                "expected_outcome": fixture["expected_outcome"],
                "observed_outcome": outcome,
                "measurements": {
                    "algorithm": ALGORITHM,
                    "match": match,
                    "verified": match,
                    "size_bytes": len(fixture_bytes),
                    "kind": _GENERATOR_KIND[generator],
                },
            }
        )

    observation = {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id or str(uuid.uuid4()),
        "basis": BASIS,
        "framework": FRAMEWORK,
        "framework_version": FRAMEWORK_VERSION,
        "scenario": SCENARIO,
        "scenario_version": SCENARIO_VERSION,
        "assessment_mode": ASSESSMENT_MODE,
        "execution_status": "COMPLETED",
        "observed_at": timestamp,
        "duration_ms": _duration_ms(started),
        "measurements": {"checks": checks},
        "error": None,
        "sources": {"documentation": DOCUMENTATION_URL, "references": list(REFERENCE_URLS)},
        "limitations": list(LIMITS),
    }
    validate_observation(observation)
    return observation


def _validate_header(payload: Mapping[str, Any]) -> None:
    _require_exact_keys(
        payload,
        {
            "schema", "schema_version", "run_id", "basis", "framework",
            "framework_version", "scenario", "scenario_version", "assessment_mode",
            "execution_status", "observed_at", "duration_ms", "measurements",
            "error", "sources", "limitations",
        },
        "observation",
    )
    for field, expected in (
        ("schema", SCHEMA_ID),
        ("schema_version", SCHEMA_VERSION),
        ("basis", BASIS),
        ("framework", FRAMEWORK),
        ("framework_version", FRAMEWORK_VERSION),
        ("scenario", SCENARIO),
        ("scenario_version", SCENARIO_VERSION),
        ("assessment_mode", ASSESSMENT_MODE),
    ):
        if payload[field] != expected:
            raise EvidenceValidationError(f"{field} does not match the documented value")
    if not isinstance(payload["run_id"], str) or not _UUID_PATTERN.fullmatch(payload["run_id"]):
        raise EvidenceValidationError("run_id must be a version 4 UUID")
    if payload["execution_status"] not in {"COMPLETED", "ERROR"}:
        raise EvidenceValidationError("execution_status is not recognised")
    if not _is_tz_timestamp(payload["observed_at"]):
        raise EvidenceValidationError("observed_at must be a timezone timestamp")
    if not _is_int(payload["duration_ms"], 0, MAX_DURATION_MS):
        raise EvidenceValidationError("duration_ms is outside the documented bound")

    sources = payload["sources"]
    if not isinstance(sources, dict) or set(sources) != {"documentation", "references"}:
        raise EvidenceValidationError("sources must hold documentation and references only")
    if not _is_url(sources["documentation"]):
        raise EvidenceValidationError("sources.documentation must be an https URL")
    refs = sources["references"]
    if not isinstance(refs, list) or len(refs) < 1 or not all(_is_url(r) for r in refs):
        raise EvidenceValidationError("sources.references must be a list of https URLs")

    limits = payload["limitations"]
    if not isinstance(limits, list) or not (1 <= len(limits) <= 20) or not all(_is_nonempty_str(x, 500) for x in limits):
        raise EvidenceValidationError("limitations must be a non-empty list of short strings")


def _validate_checks(value: Any) -> None:
    if not isinstance(value, dict) or set(value) != {"checks"}:
        raise EvidenceValidationError("measurements must hold checks only")
    checks = value["checks"]
    if not isinstance(checks, list) or len(checks) != 3:
        raise EvidenceValidationError("checks must hold exactly three entries")
    for check in checks:
        if not isinstance(check, dict):
            raise EvidenceValidationError("check entry must be an object")
        _require_exact_keys(
            check,
            {"test_id", "label", "expected_outcome", "observed_outcome", "measurements"},
            "check",
        )
        if check["test_id"] != "V04-T005":
            raise EvidenceValidationError("check test_id must be V04-T005")
        if check["label"] not in {"original", "modified"}:
            raise EvidenceValidationError("check label is not recognised")
        if check["expected_outcome"] not in {"PASS", "FAIL"} or check["observed_outcome"] not in {"PASS", "FAIL"}:
            raise EvidenceValidationError("check outcomes must be PASS or FAIL")
        m = check["measurements"]
        if not isinstance(m, dict):
            raise EvidenceValidationError("check measurements must be an object")
        _require_exact_keys(m, {"algorithm", "match", "verified", "size_bytes", "kind"}, "check.measurements")
        if m["algorithm"] != ALGORITHM:
            raise EvidenceValidationError("measurements.algorithm must be hmac-sha256")
        if type(m["match"]) is not bool or type(m["verified"]) is not bool or m["match"] != m["verified"]:
            raise EvidenceValidationError("measurements.match/verified must agree as booleans")
        if check["observed_outcome"] != ("PASS" if m["match"] else "FAIL"):
            raise EvidenceValidationError("observed_outcome must agree with the signature match")
        if not _is_int(m["size_bytes"], 1, MAX_FIXTURE_BYTES):
            raise EvidenceValidationError("measurements.size_bytes is outside the fixture bound")
        if m["kind"] not in {"original", "modified-bytes", "modified-signature"}:
            raise EvidenceValidationError("measurements.kind is not recognised")
    kinds = [c["measurements"]["kind"] for c in checks]
    if kinds != ["original", "modified-bytes", "modified-signature"]:
        raise EvidenceValidationError("checks must cover original, modified-bytes and modified-signature")


def validate_observation(payload: Any) -> None:
    """Validate one phase4-observation object; raise on any deviation."""

    if not isinstance(payload, dict):
        raise EvidenceValidationError("observation must be a JSON object")
    _assert_safe_tree(payload)
    _validate_header(payload)
    if payload["execution_status"] == "COMPLETED":
        if payload["error"] is not None:
            raise EvidenceValidationError("completed observation cannot contain an error")
        if payload["measurements"] is None:
            raise EvidenceValidationError("completed observation requires measurements")
        _validate_checks(payload["measurements"])
    else:
        if payload["measurements"] is not None:
            raise EvidenceValidationError("error observation must not contain measurements")
        error = payload["error"]
        if not isinstance(error, dict) or set(error) != {"code", "message"}:
            raise EvidenceValidationError("error observation requires {code, message}")
        if error["code"] not in _ERROR_CODES:
            raise EvidenceValidationError("error.code is not recognised")
        if not _is_nonempty_str(error["message"], 500):
            raise EvidenceValidationError("error.message must be a safe non-empty string")


def run_authenticated_provenance(**kwargs: Any) -> dict[str, Any]:
    return build_observation(**kwargs)


# Alias matching the testbed evidence-producer convention.
build_evidence = build_observation


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="ai_spm_testbed.data_provenance")
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--run-id", default=None)
    args = parser.parse_args(argv)

    observation = build_observation(manifest_path=args.manifest, run_id=args.run_id)
    print(json.dumps(observation, indent=2))
    return 1 if observation["execution_status"] == "ERROR" else 0


if __name__ == "__main__":
    raise SystemExit(main())