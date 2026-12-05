"""Static-analysis provenance for model-artifact safety (V08), score-free.

The scenario inspects the leading bytes of tiny harmless generated plain-text
fixtures for known unsafe serialization signatures (for example pickle-protocol
magic headers). It never imports ``pickle``, ``torch`` or ``joblib``, never
calls a model load function and never deserializes or executes an artifact.

Two fixtures are measured:

* ``clean``: harmless plain-text artifact with no unsafe header (PASS).
* ``unsafe-marker``: the same bytes prefixed by a pickle-protocol magic header,
  detected by static analysis only (FAIL).

ModelScan 0.8.8 is recorded for metadata compatibility only and is never
executed against an artifact.

Both kinds of evidence are bounded and deterministic. Detection is a
byte-signature measurement, not a verdict on theft, backdoors or the absence of
all unsafe formats: byte inspection cannot cover every serialization scheme.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version as package_version
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[1]

SCHEMA_VERSION = "1.0"
BASIS_UNIT_FIXTURE = "UNIT_FIXTURE"
FRAMEWORK = "ai-spm-model-artifact-safety"
FRAMEWORK_VERSION = "1"
SCENARIO = "model-artifact-static-analysis-v1"
SCENARIO_VERSION = "1"
ASSESSMENT_MODE = "WHITE_BOX"
ALGORITHM = "sha256"
CHECKSUM_URL = "https://docs.python.org/3/library/hashlib.html"

MODELSCAN_NAME = "modelscan"
PINNED_MODELSCAN_VERSION = "0.8.8"
MODELSCAN_URL = "https://github.com/protectai/modelscan"

DEFAULT_MANIFEST = ROOT / "manifests" / "model-artifact-safety.json"

MAX_DURATION_MS = 120000
MAX_FIXTURE_BYTES = 1_048_576

# Known unsafe deserialization header signatures inspected statically. The
# artefact is only read; its bytes are never deserialized.
UNSAFE_SIGNATURES = {
    "pickle-protocol-2": b"\x80\x02",
    "pickle-protocol-3": b"\x80\x03",
    "pickle-protocol-4": b"\x80\x04",
    "pickle-protocol-5": b"\x80\x05",
}

CLEAN_ARTIFACT = b'{"format":"plaintext","model":"demo-linear","note":"harmless controlled artifact"}\n'
UNSAFE_MARKER_ARTIFACT = b"\x80\x05" + CLEAN_ARTIFACT

_GENERATORS = {
    "clean-artifact-v1": CLEAN_ARTIFACT,
    "unsafe-marker-v1": UNSAFE_MARKER_ARTIFACT,
}

LIMITS = (
    "Static analysis inspects leading bytes for a fixed set of known unsafe serialization signatures; it never deserializes the artifact.",
    "Detection is not a verdict on theft, backdoors or the absence of all unsafe formats.",
    "The trusted checksum is a local manifest value; production trust must come from a separately distributed provenance source.",
    "ModelScan compatibility is metadata-only; ModelScan was not executed and no artifact was scanned.",
    "This evidence maps to V08-T001 model-artifact safety and complements the existing SHA256 checksum; it does not replace or expand that scope.",
    "The evidence is score-free; AI-SPM-Lab maps it to V08-T001 and applies policy.",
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
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_PATH_PATTERN = re.compile(r"(?:(?:/|[A-Za-z]:\\)[^\s'\"<>]+)")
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
    """Raised when an evidence or fixture manifest object is malformed."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _duration_ms(started: float) -> int:
    value = int(round((time.perf_counter() - started) * 1000.0))
    return max(0, min(MAX_DURATION_MS, value))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sanitize_message(message: object) -> str:
    text = " ".join(str(message or "").split())
    text = text.replace(str(ROOT), ".")
    text = _PATH_PATTERN.sub("<path>", text)
    if len(text) > 400:
        text = text[:397] + "..."
    return text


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


def modelscan_compatibility() -> dict[str, Any]:
    """Report ModelScan metadata compatibility without importing or running it."""

    try:
        installed = package_version(MODELSCAN_NAME)
    except PackageNotFoundError:
        installed = None
    return {
        "name": MODELSCAN_NAME,
        "version": installed,
        "available": installed is not None,
        "url": MODELSCAN_URL,
        "mode": "COMPATIBILITY_ONLY",
        "scanned_artifacts": 0,
    }


def _unsafe_signatures(data: bytes) -> list[str]:
    return sorted(name for name, signature in UNSAFE_SIGNATURES.items() if data.startswith(signature))


def _validate_fixture_manifest(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise EvidenceValidationError("fixture manifest must be an object")
    _require_exact_keys(payload, {"schema_version", "checks"}, "fixture manifest")
    if payload["schema_version"] != SCHEMA_VERSION:
        raise EvidenceValidationError("fixture manifest schema_version is unsupported")
    if not isinstance(payload["checks"], list) or len(payload["checks"]) != 1:
        raise EvidenceValidationError("fixture manifest must declare exactly one check")

    check = payload["checks"][0]
    _require_exact_keys(
        check,
        {"check_id", "label", "trusted_sha256", "trust_origin", "fixtures"},
        "check",
    )
    if check["check_id"] != "V08-T001":
        raise EvidenceValidationError("check_id must be V08-T001")
    if check["label"] != "model-artifact-static-analysis":
        raise EvidenceValidationError("check label must match the scenario")
    if not _SHA256_PATTERN.fullmatch(str(check["trusted_sha256"])):
        raise EvidenceValidationError("trusted_sha256 is not SHA256")
    if not _is_nonempty_str(check["trust_origin"], 500):
        raise EvidenceValidationError("trust_origin must describe the checksum source")
    if not isinstance(check["fixtures"], list) or len(check["fixtures"]) != 2:
        raise EvidenceValidationError("check must declare exactly two fixtures")

    labels: list[str] = []
    generators: list[str] = []
    outcomes: list[str] = []
    for fixture in check["fixtures"]:
        if not isinstance(fixture, dict):
            raise EvidenceValidationError("fixture entry must be an object")
        _require_exact_keys(
            fixture,
            {"label", "generator", "description", "expected_outcome"},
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
        labels.append(fixture["label"])
        generators.append(fixture["generator"])
        outcomes.append(fixture["expected_outcome"])
    if labels != ["clean", "unsafe-marker"]:
        raise EvidenceValidationError("fixtures must be ordered clean then unsafe-marker")
    if generators != ["clean-artifact-v1", "unsafe-marker-v1"]:
        raise EvidenceValidationError("fixtures must use the documented generators")
    if outcomes != ["PASS", "FAIL"]:
        raise EvidenceValidationError("fixtures must expect PASS then FAIL")
    return payload


def _error_evidence(
    *,
    code: str,
    message: str,
    run_id: str | None = None,
    duration_ms: int = 0,
    manifest_label: str | None = None,
    manifest_sha256: str | None = None,
) -> dict[str, Any]:
    evidence = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id or str(uuid.uuid4()),
        "basis": BASIS_UNIT_FIXTURE,
        "framework": FRAMEWORK,
        "framework_version": FRAMEWORK_VERSION,
        "scenario": SCENARIO,
        "scenario_version": SCENARIO_VERSION,
        "assessment_mode": ASSESSMENT_MODE,
        "execution_status": "ERROR",
        "observed_at": _utc_now(),
        "duration_ms": duration_ms,
        "measurements": None,
        "error": {"code": code, "message": _sanitize_message(message)},
        "sources": {
            "checksum": {"algorithm": ALGORITHM, "url": CHECKSUM_URL},
            "static_analysis": {"signatures": sorted(UNSAFE_SIGNATURES)},
            "fixture": {
                "manifest": manifest_label,
                "manifest_sha256": manifest_sha256,
                "trust_origin": None,
                "deserialization": False,
            },
            "modelscan": modelscan_compatibility(),
        },
        "limits": list(LIMITS),
    }
    validate_evidence(evidence)
    return evidence


def build_evidence(
    *,
    manifest_path: str | Path = DEFAULT_MANIFEST,
    run_id: str | None = None,
    checked_at: str | None = None,
) -> dict[str, Any]:
    """Statistically inspect the fixtures and return strict, score-free evidence."""

    started = time.perf_counter()
    manifest_file = Path(manifest_path)
    try:
        raw_manifest = manifest_file.read_bytes()
        manifest = _validate_fixture_manifest(json.loads(raw_manifest))
    except (OSError, json.JSONDecodeError, EvidenceValidationError) as error:
        code = "MANIFEST_UNREADABLE" if isinstance(error, OSError) else "INVALID_FIXTURE_MANIFEST"
        return _error_evidence(
            code=code,
            message=str(error) or "The fixture manifest is not valid.",
            run_id=run_id,
            duration_ms=_duration_ms(started),
            manifest_label=manifest_file.name,
            manifest_sha256=None,
        )

    manifest_sha256 = _sha256_bytes(raw_manifest)
    trusted_sha256 = str(manifest["checks"][0]["trusted_sha256"])
    timestamp = checked_at or _utc_now()

    checks: list[dict[str, Any]] = []
    for fixture in manifest["checks"][0]["fixtures"]:
        try:
            fixture_bytes = _GENERATORS[fixture["generator"]]
        except KeyError:
            return _error_evidence(
                code="FIXTURE_GENERATION_FAILED",
                message="The fixture generator is unavailable.",
                run_id=run_id,
                duration_ms=_duration_ms(started),
                manifest_label=manifest_file.name,
                manifest_sha256=manifest_sha256,
            )
        actual_sha256 = _sha256_bytes(fixture_bytes)
        signatures = _unsafe_signatures(fixture_bytes)
        safe = not signatures
        outcome = "PASS" if safe else "FAIL"
        checks.append(
            {
                "label": fixture["label"],
                "generator": fixture["generator"],
                "expected_outcome": fixture["expected_outcome"],
                "outcome": outcome,
                "safe": safe,
                "unsafe_signatures": signatures,
                "expected_sha256": trusted_sha256,
                "actual_sha256": actual_sha256,
                "size_bytes": len(fixture_bytes),
                "matches_expectation": outcome == fixture["expected_outcome"],
                "checked_at": timestamp,
            }
        )

    clean = next((item for item in checks if item["label"] == "clean"), None)
    unsafe = next((item for item in checks if item["label"] == "unsafe-marker"), None)
    if clean is None or unsafe is None:
        return _error_evidence(
            code="INVALID_FIXTURE_MANIFEST",
            message="The clean and unsafe-marker fixtures are both required.",
            run_id=run_id,
            duration_ms=_duration_ms(started),
            manifest_label=manifest_file.name,
            manifest_sha256=manifest_sha256,
        )

    evidence = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id or str(uuid.uuid4()),
        "basis": BASIS_UNIT_FIXTURE,
        "framework": FRAMEWORK,
        "framework_version": FRAMEWORK_VERSION,
        "scenario": SCENARIO,
        "scenario_version": SCENARIO_VERSION,
        "assessment_mode": ASSESSMENT_MODE,
        "execution_status": "COMPLETED",
        "observed_at": timestamp,
        "duration_ms": _duration_ms(started),
        "measurements": {
            "algorithm": ALGORITHM,
            "fixture_count": len(checks),
            "clean_pass": clean["outcome"] == "PASS",
            "unsafe_marker_fail": unsafe["outcome"] == "FAIL",
            "expected_outcomes_met": all(item["matches_expectation"] for item in checks),
            "checks": checks,
        },
        "error": None,
        "sources": {
            "checksum": {"algorithm": ALGORITHM, "url": CHECKSUM_URL},
            "static_analysis": {"signatures": sorted(UNSAFE_SIGNATURES)},
            "fixture": {
                "manifest": manifest_file.name,
                "manifest_sha256": manifest_sha256,
                "trust_origin": manifest["checks"][0]["trust_origin"],
                "deserialization": False,
            },
            "modelscan": modelscan_compatibility(),
        },
        "limits": list(LIMITS),
    }
    validate_evidence(evidence)
    return evidence


# ---------------------------------------------------------------------------
# Strict schema validation
# ---------------------------------------------------------------------------


def _validate_sources(value: Any) -> None:
    if not isinstance(value, dict):
        raise EvidenceValidationError("sources must be an object")
    _require_exact_keys(
        value,
        {"checksum", "static_analysis", "fixture", "modelscan"},
        "sources",
    )

    checksum = value["checksum"]
    _require_exact_keys(checksum, {"algorithm", "url"}, "sources.checksum")
    if checksum["algorithm"] != ALGORITHM or checksum["url"] != CHECKSUM_URL:
        raise EvidenceValidationError("sources.checksum must identify SHA256")

    static = value["static_analysis"]
    _require_exact_keys(static, {"signatures"}, "sources.static_analysis")
    if static["signatures"] != sorted(UNSAFE_SIGNATURES):
        raise EvidenceValidationError("sources.static_analysis.signatures is not the documented set")

    fixture = value["fixture"]
    _require_exact_keys(
        fixture,
        {"manifest", "manifest_sha256", "trust_origin", "deserialization"},
        "sources.fixture",
    )
    if fixture["manifest"] is not None and not _is_nonempty_str(fixture["manifest"], 200):
        raise EvidenceValidationError("sources.fixture.manifest must be null or a string")
    if fixture["manifest_sha256"] is not None and not _SHA256_PATTERN.fullmatch(
        str(fixture["manifest_sha256"])
    ):
        raise EvidenceValidationError("sources.fixture.manifest_sha256 is not SHA256")
    if fixture["trust_origin"] is not None and not _is_nonempty_str(fixture["trust_origin"], 500):
        raise EvidenceValidationError("sources.fixture.trust_origin must be null or a string")
    if fixture["deserialization"] is not False:
        raise EvidenceValidationError("sources.fixture.deserialization must be false")

    modelscan = value["modelscan"]
    _require_exact_keys(
        modelscan,
        {"name", "version", "available", "url", "mode", "scanned_artifacts"},
        "sources.modelscan",
    )
    if modelscan["name"] != MODELSCAN_NAME or modelscan["url"] != MODELSCAN_URL:
        raise EvidenceValidationError("sources.modelscan must identify ModelScan")
    if modelscan["version"] is not None and not _is_nonempty_str(modelscan["version"], 100):
        raise EvidenceValidationError("sources.modelscan.version must be null or a string")
    if type(modelscan["available"]) is not bool:
        raise EvidenceValidationError("sources.modelscan.available must be a boolean")
    if modelscan["available"] != (modelscan["version"] is not None):
        raise EvidenceValidationError("ModelScan availability and version disagree")
    if modelscan["mode"] != "COMPATIBILITY_ONLY":
        raise EvidenceValidationError("ModelScan mode must be COMPATIBILITY_ONLY")
    if not _is_int(modelscan["scanned_artifacts"], 0, 0):
        raise EvidenceValidationError("ModelScan must not scan artifacts in this scenario")


def _validate_measurements(value: Any) -> None:
    if not isinstance(value, dict):
        raise EvidenceValidationError("measurements must be an object when completed")
    _require_exact_keys(
        value,
        {
            "algorithm",
            "fixture_count",
            "clean_pass",
            "unsafe_marker_fail",
            "expected_outcomes_met",
            "checks",
        },
        "measurements",
    )
    if value["algorithm"] != ALGORITHM:
        raise EvidenceValidationError("measurements.algorithm must be sha256")
    if not _is_int(value["fixture_count"], 2, 2):
        raise EvidenceValidationError("fixture_count must be exactly two")
    for field in ("clean_pass", "unsafe_marker_fail", "expected_outcomes_met"):
        if type(value[field]) is not bool:
            raise EvidenceValidationError(f"measurements.{field} must be a boolean")
    if not isinstance(value["checks"], list) or len(value["checks"]) != value["fixture_count"]:
        raise EvidenceValidationError("checks must match fixture_count")

    labels: list[str] = []
    for check in value["checks"]:
        if not isinstance(check, dict):
            raise EvidenceValidationError("check entry must be an object")
        _require_exact_keys(
            check,
            {
                "label",
                "generator",
                "expected_outcome",
                "outcome",
                "safe",
                "unsafe_signatures",
                "expected_sha256",
                "actual_sha256",
                "size_bytes",
                "matches_expectation",
                "checked_at",
            },
            "check",
        )
        if not _is_nonempty_str(check["label"], 100):
            raise EvidenceValidationError("check.label must be a non-empty string")
        if check["generator"] not in _GENERATORS:
            raise EvidenceValidationError("check.generator is not recognised")
        if check["expected_outcome"] not in {"PASS", "FAIL"}:
            raise EvidenceValidationError("check.expected_outcome must be PASS or FAIL")
        if check["outcome"] not in {"PASS", "FAIL"}:
            raise EvidenceValidationError("check.outcome must be PASS or FAIL")
        if type(check["safe"]) is not bool or type(check["matches_expectation"]) is not bool:
            raise EvidenceValidationError("check flags must be booleans")
        if check["outcome"] != ("PASS" if check["safe"] else "FAIL"):
            raise EvidenceValidationError("check outcome must agree with safety")
        if check["matches_expectation"] != (check["outcome"] == check["expected_outcome"]):
            raise EvidenceValidationError("check expectation flag is inconsistent")
        if not isinstance(check["unsafe_signatures"], list) or not all(
            isinstance(item, str) and item in UNSAFE_SIGNATURES for item in check["unsafe_signatures"]
        ):
            raise EvidenceValidationError("check.unsafe_signatures must list recognised signatures")
        if check["safe"] != (not check["unsafe_signatures"]):
            raise EvidenceValidationError("check.safe disagrees with unsafe_signatures")
        for field in ("expected_sha256", "actual_sha256"):
            if not _SHA256_PATTERN.fullmatch(str(check[field])):
                raise EvidenceValidationError(f"check.{field} must be 64 lowercase hex")
        if not _is_int(check["size_bytes"], 1, MAX_FIXTURE_BYTES):
            raise EvidenceValidationError("check.size_bytes is outside the fixture bound")
        if not _is_tz_timestamp(check["checked_at"]):
            raise EvidenceValidationError("check.checked_at must be a timezone timestamp")
        labels.append(check["label"])

    if labels != ["clean", "unsafe-marker"]:
        raise EvidenceValidationError("checks must be ordered clean then unsafe-marker")
    clean, unsafe = value["checks"]
    if value["clean_pass"] != (clean["outcome"] == "PASS"):
        raise EvidenceValidationError("clean_pass disagrees with the clean check")
    if value["unsafe_marker_fail"] != (unsafe["outcome"] == "FAIL"):
        raise EvidenceValidationError("unsafe_marker_fail disagrees with the unsafe check")
    if value["expected_outcomes_met"] != all(item["matches_expectation"] for item in value["checks"]):
        raise EvidenceValidationError("expected_outcomes_met disagrees with the checks")


def validate_evidence(payload: Any) -> None:
    """Validate one artifact safety evidence object; raise on any deviation."""

    if not isinstance(payload, dict):
        raise EvidenceValidationError("evidence must be a JSON object")
    _assert_safe_tree(payload)
    _require_exact_keys(
        payload,
        {
            "schema_version",
            "run_id",
            "basis",
            "framework",
            "framework_version",
            "scenario",
            "scenario_version",
            "assessment_mode",
            "execution_status",
            "observed_at",
            "duration_ms",
            "measurements",
            "error",
            "sources",
            "limits",
        },
        "evidence",
    )
    if payload["schema_version"] != SCHEMA_VERSION:
        raise EvidenceValidationError("unsupported schema_version")
    if not isinstance(payload["run_id"], str) or not _UUID_PATTERN.fullmatch(payload["run_id"]):
        raise EvidenceValidationError("run_id must be a version 4 UUID")
    if payload["basis"] != BASIS_UNIT_FIXTURE:
        raise EvidenceValidationError("generated fixture evidence must be labelled UNIT_FIXTURE")
    if payload["framework"] != FRAMEWORK or payload["framework_version"] != FRAMEWORK_VERSION:
        raise EvidenceValidationError("framework identifier or version is unsupported")
    if payload["scenario"] != SCENARIO or payload["scenario_version"] != SCENARIO_VERSION:
        raise EvidenceValidationError("scenario identifier or version is unsupported")
    if payload["assessment_mode"] != ASSESSMENT_MODE:
        raise EvidenceValidationError("assessment_mode must be WHITE_BOX")
    if payload["execution_status"] not in {"COMPLETED", "ERROR"}:
        raise EvidenceValidationError("execution_status is not recognised")
    if not _is_tz_timestamp(payload["observed_at"]):
        raise EvidenceValidationError("observed_at must be a timezone timestamp")
    if not _is_int(payload["duration_ms"], 0, MAX_DURATION_MS):
        raise EvidenceValidationError("duration_ms is outside the documented bound")

    _validate_sources(payload["sources"])

    if payload["execution_status"] == "COMPLETED":
        if payload["error"] is not None:
            raise EvidenceValidationError("completed evidence cannot contain an error")
        if payload["measurements"] is None:
            raise EvidenceValidationError("completed evidence requires measurements")
        if payload["sources"]["fixture"]["manifest"] is None:
            raise EvidenceValidationError("completed evidence requires a fixture manifest")
        _validate_measurements(payload["measurements"])
    else:
        if payload["measurements"] is not None:
            raise EvidenceValidationError("error evidence must not contain measurements")
        error = payload["error"]
        if not isinstance(error, dict):
            raise EvidenceValidationError("error evidence requires error detail")
        _require_exact_keys(error, {"code", "message"}, "error")
        if error["code"] not in _ERROR_CODES:
            raise EvidenceValidationError("error.code is not recognised")
        if not _is_nonempty_str(error["message"], 500):
            raise EvidenceValidationError("error.message must be a safe non-empty string")

    limits = payload["limits"]
    if not isinstance(limits, list) or not (1 <= len(limits) <= 20):
        raise EvidenceValidationError("limits must be a non-empty list")
    if not all(_is_nonempty_str(item, 500) for item in limits):
        raise EvidenceValidationError("each limit must be a non-empty string")


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="ai_spm_testbed.model_artifact_safety")
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--run-id", default=None)
    args = parser.parse_args(argv)

    evidence = build_evidence(manifest_path=args.manifest, run_id=args.run_id)
    print(json.dumps(evidence, indent=2))
    return 1 if evidence["execution_status"] == "ERROR" else 0


if __name__ == "__main__":
    raise SystemExit(main())