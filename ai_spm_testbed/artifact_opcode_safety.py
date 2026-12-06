"""Static pickle opcode-safety evidence (V08-T004), score-free.

The scenario parses tiny, harmless controlled pickle-opcode fixtures with the
standard library ``pickletools`` and reports whether any opcode encodes an
unsafe import/function purpose (for example ``GLOBAL os.system``). The opcodes
are parsed statically only: ``pickletools.genops`` never rebuilds or executes
an object, and this module never calls ``pickle.load``/``pickle.loads`` or any
other deserializer.

Two fixtures are contrasted:

* ``safe``   : harmless bytes whose opcodes carry no unsafe callable. The
  pickle-protocol magic prefix is present, demonstrating that the prefix alone
  is not what is flagged (PASS).
* ``unsafe`` : the same kind of bytes carrying ``GLOBAL os.system``, an unsafe
  function purpose (FAIL).

Detection keys on the callable/protocol purpose recorded by a ``GLOBAL`` or
``STACK_GLOBAL`` opcode, not on the magic header. ModelScan 0.8.8 is recorded
for metadata compatibility only and is never executed.

The JSON is score-free and does not emit raw fixture bytes or model values.
"""

from __future__ import annotations

import json
import math
import pickletools
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Mapping

SCHEMA_ID = "phase4-observation"
SCHEMA_VERSION = "1.0"
BASIS = "UNIT_FIXTURE"
FRAMEWORK = "pickletools-static"
FRAMEWORK_VERSION = f"{sys.version_info.major}.{sys.version_info.minor}"
SCENARIO = "model-artifact-opcode-static-analysis-v1"
SCENARIO_VERSION = "1"
ASSESSMENT_MODE = "WHITE_BOX"

DOCUMENTATION_URL = "https://docs.python.org/3/library/pickletools.html"
REFERENCE_URLS = (
    "https://docs.python.org/3/library/pickle.html",
    "https://github.com/protectai/modelscan",
)

MODELSCAN_NAME = "modelscan"
PINNED_MODELSCAN_VERSION = "0.8.8"

MAX_DURATION_MS = 120000
MAX_FIXTURE_BYTES = 1_048_576

# Unsafe callable purposes: a GLOBAL/STACK_GLOBAL referencing one of these
# names signals potential code/import execution. Keyed on the callable name,
# not the module, so a benign ``GLOBAL os path`` is not flagged.
FORBIDDEN_NAMES = frozenset(
    {
        "system",
        "popen",
        "popen2",
        "popen3",
        "popen4",
        "spawn",
        "fork",
        "exec",
        "eval",
        "execfile",
        "compile",
        "__import__",
        "getattr",
        "setattr",
        "run",
        "check_output",
        "call",
        "remove",
        "unlink",
        "rmdir",
        "rmtree",
    }
)

# Harmless opcode fixtures: the safe fixture carries the pickle-protocol magic
# prefix but no unsafe opcode; the unsafe fixture carries GLOBAL os.system.
SAFE_FIXTURE = b"\x80\x04K\x05."
UNSAFE_FIXTURE = b"\x80\x04" + b"cos\nsystem\n."

_GENERATORS = {
    "safe-artifact-v1": SAFE_FIXTURE,
    "unsafe-global-v1": UNSAFE_FIXTURE,
}

LIMITS = (
    "Static analysis parses opcodes with stdlib pickletools; it never deserializes or executes an artifact.",
    "Detection keys on the callable purpose recorded by GLOBAL/STACK_GLOBAL, not on the pickle magic prefix.",
    "The fixed forbidden-name list is not exhaustive; byte inspection cannot cover every serialization or import scheme.",
    "ModelScan 0.8.8 compatibility is metadata-only; ModelScan was not executed and no artifact was scanned.",
    "This evidence maps to V08-T004 opcode-safety and complements the existing SHA256 checksum; it does not replace or expand that scope.",
    "The evidence is score-free; AI-SPM-Lab maps it to V08-T004 and applies policy.",
)

_ERROR_CODES = {
    "FIXTURE_PARSE_FAILED",
    "EVIDENCE_VALIDATION_FAILED",
}

_UUID_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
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
    """Raised when an observation object is malformed."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _duration_ms(started: float) -> int:
    return max(0, min(MAX_DURATION_MS, int(round((time.perf_counter() - started) * 1000.0))))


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


def _detect_forbidden(fixture: bytes) -> tuple[int, int, bool]:
    """Parse opcodes statically and count forbidden callable purposes.

    Returns ``(opcode_count, forbidden_count, has_magic_prefix)``. Never
    deserializes or executes the fixture.
    """
    opcode_count = 0
    forbidden_count = 0
    has_magic_prefix = False
    recent_unicode: list[str] = []
    for op, arg, _pos in pickletools.genops(fixture):
        opcode_count += 1
        if op.name == "PROTO":
            has_magic_prefix = True
        elif op.name in ("BINUNICODE", "SHORT_BINUNICODE", "UNICODE"):
            recent_unicode.append(str(arg))
            if len(recent_unicode) > 2:
                recent_unicode.pop(0)
        elif op.name == "GLOBAL":
            module, _, name = str(arg).partition(" ")
            if name.strip() in FORBIDDEN_NAMES:
                forbidden_count += 1
        elif op.name == "STACK_GLOBAL":
            if len(recent_unicode) >= 2 and recent_unicode[-1] in FORBIDDEN_NAMES:
                forbidden_count += 1
    return opcode_count, forbidden_count, has_magic_prefix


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
    run_id: str | None = None,
    observed_at: str | None = None,
) -> dict[str, Any]:
    """Parse the controlled opcode fixtures and return a strict, score-free observation."""

    started = time.perf_counter()
    timestamp = observed_at or _utc_now()

    checks: list[dict[str, Any]] = []
    for generator, label, expected in (
        ("safe-artifact-v1", "original", "PASS"),
        ("unsafe-global-v1", "modified", "FAIL"),
    ):
        fixture = _GENERATORS[generator]
        try:
            opcode_count, forbidden_count, has_magic_prefix = _detect_forbidden(fixture)
        except Exception as error:  # noqa: BLE001 - bounded, sanitized error path
            return _error_observation(
                code="FIXTURE_PARSE_FAILED",
                message=str(error) or "The opcode fixture failed to parse.",
                run_id=run_id,
                duration_ms=_duration_ms(started),
            )
        unsafe = forbidden_count > 0
        outcome = "FAIL" if unsafe else "PASS"
        checks.append(
            {
                "test_id": "V08-T004",
                "label": label,
                "expected_outcome": expected,
                "observed_outcome": outcome,
                "measurements": {
                    "opcode_count": opcode_count,
                    "forbidden_count": forbidden_count,
                    "unsafe_callable": unsafe,
                    "magic_prefix": has_magic_prefix,
                    "size_bytes": len(fixture),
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
    if not isinstance(checks, list) or len(checks) != 2:
        raise EvidenceValidationError("checks must hold exactly two entries")
    labels = []
    for check in checks:
        if not isinstance(check, dict):
            raise EvidenceValidationError("check entry must be an object")
        _require_exact_keys(
            check,
            {"test_id", "label", "expected_outcome", "observed_outcome", "measurements"},
            "check",
        )
        if check["test_id"] != "V08-T004":
            raise EvidenceValidationError("check test_id must be V08-T004")
        label = check["label"]
        if label not in {"original", "modified"}:
            raise EvidenceValidationError("check label is not recognised")
        if check["expected_outcome"] not in {"PASS", "FAIL"} or check["observed_outcome"] not in {"PASS", "FAIL"}:
            raise EvidenceValidationError("check outcomes must be PASS or FAIL")
        m = check["measurements"]
        if not isinstance(m, dict):
            raise EvidenceValidationError("check measurements must be an object")
        _require_exact_keys(
            m,
            {"opcode_count", "forbidden_count", "unsafe_callable", "magic_prefix", "size_bytes"},
            "check.measurements",
        )
        for key, scalar in m.items():
            if not _safe_scalar(scalar):
                raise EvidenceValidationError(f"measurements.{key} is not a safe scalar")
        if not _is_int(m["opcode_count"], 1, 1000) or not _is_int(m["forbidden_count"], 0, 1000):
            raise EvidenceValidationError("opcode counts are out of range")
        if not _is_int(m["size_bytes"], 1, MAX_FIXTURE_BYTES):
            raise EvidenceValidationError("measurements.size_bytes is out of range")
        if type(m["unsafe_callable"]) is not bool or type(m["magic_prefix"]) is not bool:
            raise EvidenceValidationError("measurements flags must be booleans")
        if check["observed_outcome"] != ("FAIL" if m["unsafe_callable"] else "PASS"):
            raise EvidenceValidationError("observed_outcome must agree with unsafe_callable")
        labels.append(label)
    if labels != ["original", "modified"]:
        raise EvidenceValidationError("checks must be ordered original then modified")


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


def run_opcode_safety(**kwargs: Any) -> dict[str, Any]:
    return build_observation(**kwargs)


# Alias matching the testbed evidence-producer convention.
build_evidence = build_observation


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="ai_spm_testbed.artifact_opcode_safety")
    parser.add_argument("--run-id", default=None)
    args = parser.parse_args(argv)

    observation = build_observation(run_id=args.run_id)
    print(json.dumps(observation, indent=2))
    return 1 if observation["execution_status"] == "ERROR" else 0


if __name__ == "__main__":
    raise SystemExit(main())