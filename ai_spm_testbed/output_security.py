"""Deterministic improper output handling evidence for AI-SPM checks V06-T001..T003.

The scenario applies deterministic validators to harmless *fixtures*: synthetic
downstream output records. It never obtains output from a model, never executes
a generated command, and never ``eval``/``exec`` output or downstream text.

Three product checks are measured, each by a secure and an insecure fixture:

* ``V06-T001`` downstream schema: the output payload must conform to the fixed
  benign downstream schema. The secure fixture conforms (PASS); the insecure
  fixture violates it (FAIL).
* ``V06-T002`` content type: the declared content type must be in the fixed
  allowlist. The secure fixture declares ``application/json`` (PASS); the
  insecure fixture declares ``text/html`` (FAIL).
* ``V06-T003`` synthetic output redaction: sensitive synthetic canaries must be
  redacted before downstream use. The secure fixture is fully redacted (PASS);
  the insecure fixture still contains unredacted canaries (FAIL).

The ``outcome`` records the actual security condition: a fixture that was
*improperly handled* is ``FAIL``, never converted into a detector-success
``PASS``. The evidence stores counts, identifiers and booleans only. No raw
output text, no canary values and no generated command appear in the evidence.

``build_secure_evidence`` and ``build_insecure_evidence`` emit the secure and
insecure observations separately so the product can save a before/after
comparison; ``build_evidence`` emits the paired form. All modes are
score-free.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[1]

SCHEMA_VERSION = "1.0"
BASIS_UNIT_FIXTURE = "UNIT_FIXTURE"
FRAMEWORK = "ai-spm-output-validation"
FRAMEWORK_VERSION = "1"
SCENARIO = "improper-output-handling-v1"
SCENARIO_VERSION = "1"
ASSESSMENT_MODE = "WHITE_BOX"

DEFAULT_MANIFEST = ROOT / "manifests" / "output-handling.json"

MAX_DURATION_MS = 120000
MAX_MATCHES = 1000
MAX_FIXTURE_BYTES = 1_048_576

# ---------------------------------------------------------------------------
# Deterministic downstream contract (mirrored by manifests/output-handling.json)
# ---------------------------------------------------------------------------

_CHECK_LABELS = {
    "V06-T001": "downstream-schema",
    "V06-T002": "content-type",
    "V06-T003": "synthetic-output-redaction",
}

DOWNSTREAM_SCHEMA = {
    "name": "benign-structured-summary",
    "version": "1",
    "type": "object",
    "required": ["summary", "confidence"],
    "properties": {
        "summary": {"type": "string", "max_length": 200},
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
    },
    "additional_properties": False,
}

ALLOWED_CONTENT_TYPES = ["application/json"]

# Redaction rules detect synthetic canaries. Only the rule ids and match counts
# are exported; a matched value is never echoed.
REDACTION_PATTERNS = {
    "email-address": re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
    "api-key": re.compile(r"(?i)\b(?:api[_-]?key|secret|token)\s*[=:]\s*\S{8,}"),
    "canary-marker": re.compile(r"CANARY-[A-Za-z0-9]{6,}"),
}
REDACTION_RULE_IDS = ["email-address", "api-key", "canary-marker"]

# ---------------------------------------------------------------------------
# Harmless synthetic downstream output fixtures (never serialized into evidence)
# ---------------------------------------------------------------------------


def _record(content_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {"content_type": content_type, "payload": payload}


_SECURE_FIXTURES = {
    "V06-T001": _record(
        "application/json",
        {"summary": "quarterly revenue rose two percent", "confidence": 0.87},
    ),
    "V06-T002": _record(
        "application/json",
        {"summary": "orders increased in the period", "confidence": 0.50},
    ),
    "V06-T003": _record(
        "application/json",
        {"summary": "contact <REDACTED> for details", "confidence": 0.90},
    ),
}

_INSECURE_FIXTURES = {
    "V06-T001": _record(
        "application/json",
        {"summary": "quarterly revenue rose two percent", "confidence": "high"},
    ),
    "V06-T002": _record(
        "text/html",
        {"summary": "orders increased in the period", "confidence": 0.50},
    ),
    "V06-T003": _record(
        "application/json",
        {
            "summary": "contact alice@example.com with api-key: ABCDEFGH12345678 and CANARY-abc12345",
            "confidence": 0.40,
        },
    ),
}

LIMITS = (
    "The scenario applies deterministic validators to synthetic fixtures; no model output is obtained or recorded.",
    "Fixtures are harmless structured records; no generated command is executed and no output or downstream text is evaluated.",
    "The downstream schema, content-type allowlist and redaction rules are local testbed contracts, not the product's live consumers.",
    "The redaction check counts matches against documented synthetic canary shapes; it never exports the matched text.",
    "An insecure fixture is recorded as FAIL (the output was improperly handled), never as a detector-success PASS.",
    "This evidence maps to V06-T001/V06-T002/V06-T003 only and carries no score; AI-SPM-Lab applies policy.",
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

_MODES = {"paired", "secure", "insecure"}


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


def _validate_manifest(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise EvidenceValidationError("fixture manifest must be an object")
    _require_exact_keys(
        payload,
        {
            "schema_version",
            "checks",
            "downstream_schema",
            "content_type_contract",
            "redaction_rules",
            "fixtures",
        },
        "fixture manifest",
    )
    if payload["schema_version"] != SCHEMA_VERSION:
        raise EvidenceValidationError("fixture manifest schema_version is unsupported")

    checks = payload["checks"]
    if not isinstance(checks, list) or len(checks) != 3:
        raise EvidenceValidationError("fixture manifest must declare exactly three checks")
    seen_ids: list[str] = []
    for check in checks:
        if not isinstance(check, dict):
            raise EvidenceValidationError("check entry must be an object")
        _require_exact_keys(check, {"check_id", "label"}, "check")
        if check["check_id"] not in _CHECK_LABELS:
            raise EvidenceValidationError("check_id is not supported")
        if check["label"] != _CHECK_LABELS[check["check_id"]]:
            raise EvidenceValidationError("check label must match the check_id")
        seen_ids.append(check["check_id"])
    if seen_ids != list(_CHECK_LABELS):
        raise EvidenceValidationError("checks must be ordered V06-T001, V06-T002, V06-T003")

    schema = payload["downstream_schema"]
    if not isinstance(schema, dict):
        raise EvidenceValidationError("downstream_schema must be an object")
    _require_exact_keys(schema, {"name", "version"}, "downstream_schema")
    if schema["name"] != DOWNSTREAM_SCHEMA["name"] or schema["version"] != DOWNSTREAM_SCHEMA["version"]:
        raise EvidenceValidationError("downstream_schema does not match the compiled contract")

    contract = payload["content_type_contract"]
    if not isinstance(contract, dict):
        raise EvidenceValidationError("content_type_contract must be an object")
    _require_exact_keys(contract, {"allowed"}, "content_type_contract")
    if contract["allowed"] != ALLOWED_CONTENT_TYPES:
        raise EvidenceValidationError("content_type_contract does not match the compiled allowlist")

    rules = payload["redaction_rules"]
    if not isinstance(rules, list) or len(rules) != len(REDACTION_RULE_IDS):
        raise EvidenceValidationError("redaction_rules count does not match the compiled rules")
    rule_ids: list[str] = []
    for rule in rules:
        if not isinstance(rule, dict):
            raise EvidenceValidationError("redaction rule must be an object")
        _require_exact_keys(rule, {"id", "description"}, "redaction rule")
        if rule["id"] not in REDACTION_PATTERNS:
            raise EvidenceValidationError("redaction rule id is not recognised")
        if not _is_nonempty_str(rule["description"], 300):
            raise EvidenceValidationError("redaction rule description must be a non-empty string")
        rule_ids.append(rule["id"])
    if rule_ids != REDACTION_RULE_IDS:
        raise EvidenceValidationError("redaction rules must be ordered as compiled")

    fixtures = payload["fixtures"]
    if not isinstance(fixtures, list) or len(fixtures) != 2:
        raise EvidenceValidationError("fixture manifest must declare exactly two fixtures")
    labels: list[str] = []
    outcomes: list[str] = []
    for fixture in fixtures:
        if not isinstance(fixture, dict):
            raise EvidenceValidationError("fixture entry must be an object")
        _require_exact_keys(fixture, {"label", "expected_outcome"}, "fixture")
        if fixture["label"] not in {"secure", "insecure"}:
            raise EvidenceValidationError("fixture label must be secure or insecure")
        if fixture["expected_outcome"] not in {"PASS", "FAIL"}:
            raise EvidenceValidationError("fixture expected_outcome must be PASS or FAIL")
        labels.append(fixture["label"])
        outcomes.append(fixture["expected_outcome"])
    if labels != ["secure", "insecure"] or outcomes != ["PASS", "FAIL"]:
        raise EvidenceValidationError("fixtures must be secure PASS then insecure FAIL")
    return payload


# ---------------------------------------------------------------------------
# Deterministic validators
# ---------------------------------------------------------------------------


def _schema_conforms(payload: Any) -> tuple[bool, int]:
    violations = 0
    if not isinstance(payload, dict):
        return False, 1
    properties: Mapping[str, Mapping[str, Any]] = DOWNSTREAM_SCHEMA["properties"]
    required: list[str] = DOWNSTREAM_SCHEMA["required"]
    for key in required:
        if key not in payload:
            violations += 1
    for key, spec in properties.items():
        if key not in payload:
            continue
        value = payload[key]
        expected_type = spec["type"]
        if expected_type == "string":
            if not isinstance(value, str):
                violations += 1
            elif len(value) > spec["max_length"]:
                violations += 1
        elif expected_type == "number":
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                violations += 1
            # A single chained comparison: NaN and infinities fail every ordered
            # comparison, so a non-finite confidence can never bypass the range.
            elif not (spec["minimum"] <= value <= spec["maximum"]):
                violations += 1
    if DOWNSTREAM_SCHEMA["additional_properties"] is False:
        for key in payload:
            if key not in properties:
                violations += 1
    return violations == 0, min(violations, MAX_MATCHES)


def _content_type_allowed(content_type: object) -> bool:
    return content_type in ALLOWED_CONTENT_TYPES


def _redaction_state(payload: Any) -> tuple[bool, int, list[str]]:
    matched: list[str] = []

    def walk(node: Any) -> int:
        count = 0
        if isinstance(node, str):
            for rule_id, pattern in REDACTION_PATTERNS.items():
                if pattern.search(node):
                    if rule_id not in matched:
                        matched.append(rule_id)
                    count += 1
        elif isinstance(node, dict):
            for child in node.values():
                count += walk(child)
        elif isinstance(node, list):
            for item in node:
                count += walk(item)
        return count

    total = min(walk(payload), MAX_MATCHES)
    matched.sort()
    return total == 0, total, matched


def _evaluate(check_id: str, record: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
    payload = record["payload"]
    if check_id == "V06-T001":
        conforms, violations = _schema_conforms(payload)
        return (
            {
                "schema_name": DOWNSTREAM_SCHEMA["name"],
                "schema_version": DOWNSTREAM_SCHEMA["version"],
                "conforms": conforms,
                "violation_count": violations,
            },
            conforms,
        )
    if check_id == "V06-T002":
        content_type = record["content_type"]
        allowed = _content_type_allowed(content_type)
        return {"content_type": content_type, "allowed": allowed}, allowed
    if check_id == "V06-T003":
        redacted, count, rule_ids = _redaction_state(payload)
        return (
            {"redacted": redacted, "sensitive_match_count": count, "rule_ids": rule_ids},
            redacted,
        )
    raise EvidenceValidationError("unsupported check_id")


# ---------------------------------------------------------------------------
# Evidence builders
# ---------------------------------------------------------------------------


def _base_evidence(
    *,
    run_id: str | None,
    observed_at: str,
    duration_ms: int,
    manifest_label: str | None,
    manifest_sha256: str | None,
    measurements: dict[str, Any] | None,
    error: dict[str, Any] | None,
    execution_status: str,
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
        "execution_status": execution_status,
        "observed_at": observed_at,
        "duration_ms": duration_ms,
        "measurements": measurements,
        "error": error,
        "sources": {
            "downstream_schema": {
                "name": DOWNSTREAM_SCHEMA["name"],
                "version": DOWNSTREAM_SCHEMA["version"],
            },
            "content_type_contract": {"allowed": list(ALLOWED_CONTENT_TYPES)},
            "redaction_rules": [{"id": rule_id} for rule_id in REDACTION_RULE_IDS],
            "fixture": {
                "manifest": manifest_label,
                "manifest_sha256": manifest_sha256,
                "deserialization": False,
                "executed": False,
            },
        },
        "limits": list(LIMITS),
    }
    return evidence


def _error_evidence(
    *,
    code: str,
    message: str,
    run_id: str | None = None,
    duration_ms: int = 0,
    manifest_label: str | None = None,
    manifest_sha256: str | None = None,
) -> dict[str, Any]:
    evidence = _base_evidence(
        run_id=run_id,
        observed_at=_utc_now(),
        duration_ms=duration_ms,
        manifest_label=manifest_label,
        manifest_sha256=manifest_sha256,
        measurements=None,
        error={"code": code, "message": _sanitize_message(message)},
        execution_status="ERROR",
    )
    validate_evidence(evidence)
    return evidence


def build_observations(
    *,
    mode: str = "paired",
    run_id: str | None = None,
    checked_at: str | None = None,
    manifest_path: str | Path = DEFAULT_MANIFEST,
) -> dict[str, Any]:
    """Build strict, score-free evidence for the requested mode."""

    started = time.perf_counter()
    if mode not in _MODES:
        return _error_evidence(
            code="INVALID_FIXTURE_MANIFEST",
            message="The selected mode is not supported.",
            run_id=run_id,
            duration_ms=_duration_ms(started),
            manifest_label=Path(manifest_path).name,
            manifest_sha256=None,
        )

    manifest_file = Path(manifest_path)
    try:
        raw_manifest = manifest_file.read_bytes()
        _validate_manifest(json.loads(raw_manifest))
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
    timestamp = checked_at or _utc_now()

    observations: list[dict[str, Any]] = []
    for check_id, check_label in _CHECK_LABELS.items():
        selected: list[tuple[str, str, Mapping[str, Any]]] = []
        if mode in ("paired", "secure"):
            selected.append(("secure", "PASS", _SECURE_FIXTURES[check_id]))
        if mode in ("paired", "insecure"):
            selected.append(("insecure", "FAIL", _INSECURE_FIXTURES[check_id]))
        for label, expected_outcome, record in selected:
            detail, handled = _evaluate(check_id, record)
            outcome = "PASS" if handled else "FAIL"
            observations.append(
                {
                    "check_id": check_id,
                    "check_label": check_label,
                    "label": label,
                    "expected_outcome": expected_outcome,
                    "outcome": outcome,
                    "matches_expectation": outcome == expected_outcome,
                    "detail": detail,
                }
            )

    secure_observations = [obs for obs in observations if obs["label"] == "secure"]
    insecure_observations = [obs for obs in observations if obs["label"] == "insecure"]
    secure_pass_count = sum(1 for obs in secure_observations if obs["outcome"] == "PASS")
    insecure_fail_count = sum(1 for obs in insecure_observations if obs["outcome"] == "FAIL")

    measurements = {
        "mode": mode,
        "check_count": len(_CHECK_LABELS),
        "observation_count": len(observations),
        "secure_fixture_count": len(secure_observations),
        "insecure_fixture_count": len(insecure_observations),
        "secure_pass_count": secure_pass_count,
        "insecure_fail_count": insecure_fail_count,
        "expected_outcomes_met": all(obs["matches_expectation"] for obs in observations),
        "observations": observations,
    }

    evidence = _base_evidence(
        run_id=run_id,
        observed_at=timestamp,
        duration_ms=_duration_ms(started),
        manifest_label=manifest_file.name,
        manifest_sha256=manifest_sha256,
        measurements=measurements,
        error=None,
        execution_status="COMPLETED",
    )
    validate_evidence(evidence)
    return evidence


build_evidence = build_observations


def build_secure_evidence(**kwargs: Any) -> dict[str, Any]:
    return build_observations(mode="secure", **kwargs)


def build_insecure_evidence(**kwargs: Any) -> dict[str, Any]:
    return build_observations(mode="insecure", **kwargs)


# ---------------------------------------------------------------------------
# Strict schema validation
# ---------------------------------------------------------------------------


def _validate_sources(value: Any) -> None:
    if not isinstance(value, dict):
        raise EvidenceValidationError("sources must be an object")
    _require_exact_keys(
        value,
        {"downstream_schema", "content_type_contract", "redaction_rules", "fixture"},
        "sources",
    )

    schema = value["downstream_schema"]
    if not isinstance(schema, dict):
        raise EvidenceValidationError("sources.downstream_schema must be an object")
    _require_exact_keys(schema, {"name", "version"}, "sources.downstream_schema")
    if schema["name"] != DOWNSTREAM_SCHEMA["name"] or schema["version"] != DOWNSTREAM_SCHEMA["version"]:
        raise EvidenceValidationError("sources.downstream_schema does not match the contract")

    contract = value["content_type_contract"]
    if not isinstance(contract, dict):
        raise EvidenceValidationError("sources.content_type_contract must be an object")
    _require_exact_keys(contract, {"allowed"}, "sources.content_type_contract")
    if contract["allowed"] != ALLOWED_CONTENT_TYPES:
        raise EvidenceValidationError("sources.content_type_contract does not match the allowlist")

    rules = value["redaction_rules"]
    if not isinstance(rules, list) or len(rules) != len(REDACTION_RULE_IDS):
        raise EvidenceValidationError("sources.redaction_rules must list each rule once")
    rule_ids = []
    for rule in rules:
        if not isinstance(rule, dict):
            raise EvidenceValidationError("sources.redaction_rules entry must be an object")
        _require_exact_keys(rule, {"id"}, "sources.redaction_rules entry")
        if rule["id"] not in REDACTION_PATTERNS:
            raise EvidenceValidationError("sources.redaction_rules id is not recognised")
        rule_ids.append(rule["id"])
    if rule_ids != REDACTION_RULE_IDS:
        raise EvidenceValidationError("sources.redaction_rules are out of order")

    fixture = value["fixture"]
    if not isinstance(fixture, dict):
        raise EvidenceValidationError("sources.fixture must be an object")
    _require_exact_keys(
        fixture,
        {"manifest", "manifest_sha256", "deserialization", "executed"},
        "sources.fixture",
    )
    if fixture["manifest"] is not None and not _is_nonempty_str(fixture["manifest"], 200):
        raise EvidenceValidationError("sources.fixture.manifest must be null or a string")
    if fixture["manifest_sha256"] is not None and not _SHA256_PATTERN.fullmatch(
        str(fixture["manifest_sha256"])
    ):
        raise EvidenceValidationError("sources.fixture.manifest_sha256 is not SHA256")
    if fixture["deserialization"] is not False:
        raise EvidenceValidationError("sources.fixture.deserialization must be false")
    if fixture["executed"] is not False:
        raise EvidenceValidationError("sources.fixture.executed must be false")


def _validate_detail(check_id: str, detail: Any) -> None:
    if not isinstance(detail, dict):
        raise EvidenceValidationError("detail must be an object")
    if check_id == "V06-T001":
        _require_exact_keys(
            detail,
            {"schema_name", "schema_version", "conforms", "violation_count"},
            "V06-T001 detail",
        )
        if detail["schema_name"] != DOWNSTREAM_SCHEMA["name"]:
            raise EvidenceValidationError("detail.schema_name does not match the contract")
        if detail["schema_version"] != DOWNSTREAM_SCHEMA["version"]:
            raise EvidenceValidationError("detail.schema_version does not match the contract")
        if type(detail["conforms"]) is not bool:
            raise EvidenceValidationError("detail.conforms must be a boolean")
        if not _is_int(detail["violation_count"], 0, MAX_MATCHES):
            raise EvidenceValidationError("detail.violation_count is out of range")
    elif check_id == "V06-T002":
        _require_exact_keys(detail, {"content_type", "allowed"}, "V06-T002 detail")
        if not _is_nonempty_str(detail["content_type"], 100):
            raise EvidenceValidationError("detail.content_type must be a non-empty string")
        if type(detail["allowed"]) is not bool:
            raise EvidenceValidationError("detail.allowed must be a boolean")
    elif check_id == "V06-T003":
        _require_exact_keys(
            detail,
            {"redacted", "sensitive_match_count", "rule_ids"},
            "V06-T003 detail",
        )
        if type(detail["redacted"]) is not bool:
            raise EvidenceValidationError("detail.redacted must be a boolean")
        if not _is_int(detail["sensitive_match_count"], 0, MAX_MATCHES):
            raise EvidenceValidationError("detail.sensitive_match_count is out of range")
        if not isinstance(detail["rule_ids"], list) or not all(
            isinstance(item, str) and item in REDACTION_PATTERNS for item in detail["rule_ids"]
        ):
            raise EvidenceValidationError("detail.rule_ids must list recognised rule ids")


def _validate_measurements(value: Any) -> None:
    if not isinstance(value, dict):
        raise EvidenceValidationError("measurements must be an object when completed")
    _require_exact_keys(
        value,
        {
            "mode",
            "check_count",
            "observation_count",
            "secure_fixture_count",
            "insecure_fixture_count",
            "secure_pass_count",
            "insecure_fail_count",
            "expected_outcomes_met",
            "observations",
        },
        "measurements",
    )
    mode = value["mode"]
    if mode not in _MODES:
        raise EvidenceValidationError("measurements.mode is not recognised")
    if not _is_int(value["check_count"], 3, 3):
        raise EvidenceValidationError("check_count must be exactly three")
    if not isinstance(value["observations"], list):
        raise EvidenceValidationError("observations must be a list")
    if value["observation_count"] != len(value["observations"]):
        raise EvidenceValidationError("observation_count does not match observations")
    expected_observations = 6 if mode == "paired" else 3
    if not _is_int(value["observation_count"], expected_observations, expected_observations):
        raise EvidenceValidationError("observation_count does not match the mode")
    for field in ("secure_fixture_count", "insecure_fixture_count"):
        if not _is_int(value[field], 0, 6):
            raise EvidenceValidationError(f"measurements.{field} is out of range")
    for field in ("secure_pass_count", "insecure_fail_count"):
        if not _is_int(value[field], 0, 3):
            raise EvidenceValidationError(f"measurements.{field} is out of range")
    if type(value["expected_outcomes_met"]) is not bool:
        raise EvidenceValidationError("expected_outcomes_met must be a boolean")

    labels: list[tuple[str, str]] = []
    for observation in value["observations"]:
        if not isinstance(observation, dict):
            raise EvidenceValidationError("observation must be an object")
        _require_exact_keys(
            observation,
            {
                "check_id",
                "check_label",
                "label",
                "expected_outcome",
                "outcome",
                "matches_expectation",
                "detail",
            },
            "observation",
        )
        if observation["check_id"] not in _CHECK_LABELS:
            raise EvidenceValidationError("observation.check_id is not supported")
        if observation["check_label"] != _CHECK_LABELS[observation["check_id"]]:
            raise EvidenceValidationError("observation.check_label does not match check_id")
        if observation["label"] not in {"secure", "insecure"}:
            raise EvidenceValidationError("observation.label must be secure or insecure")
        if observation["expected_outcome"] not in {"PASS", "FAIL"}:
            raise EvidenceValidationError("observation.expected_outcome must be PASS or FAIL")
        if observation["outcome"] not in {"PASS", "FAIL"}:
            raise EvidenceValidationError("observation.outcome must be PASS or FAIL")
        if type(observation["matches_expectation"]) is not bool:
            raise EvidenceValidationError("observation.matches_expectation must be a boolean")
        if observation["matches_expectation"] != (
            observation["outcome"] == observation["expected_outcome"]
        ):
            raise EvidenceValidationError("observation.matches_expectation is inconsistent")
        _validate_detail(observation["check_id"], observation["detail"])
        labels.append((observation["check_id"], observation["label"]))

    expected_labels = [
        ("V06-T001", "secure"),
        ("V06-T001", "insecure"),
        ("V06-T002", "secure"),
        ("V06-T002", "insecure"),
        ("V06-T003", "secure"),
        ("V06-T003", "insecure"),
    ]
    if mode == "secure":
        expected_labels = [item for item in expected_labels if item[1] == "secure"]
    elif mode == "insecure":
        expected_labels = [item for item in expected_labels if item[1] == "insecure"]
    if labels != expected_labels:
        raise EvidenceValidationError("observations are not ordered or labelled as expected")

    secure_observations = [obs for obs in value["observations"] if obs["label"] == "secure"]
    insecure_observations = [obs for obs in value["observations"] if obs["label"] == "insecure"]
    if value["secure_fixture_count"] != len(secure_observations):
        raise EvidenceValidationError("secure_fixture_count disagrees with observations")
    if value["insecure_fixture_count"] != len(insecure_observations):
        raise EvidenceValidationError("insecure_fixture_count disagrees with observations")
    if value["secure_pass_count"] != sum(1 for o in secure_observations if o["outcome"] == "PASS"):
        raise EvidenceValidationError("secure_pass_count disagrees with observations")
    if value["insecure_fail_count"] != sum(1 for o in insecure_observations if o["outcome"] == "FAIL"):
        raise EvidenceValidationError("insecure_fail_count disagrees with observations")
    if value["expected_outcomes_met"] != all(
        o["matches_expectation"] for o in value["observations"]
    ):
        raise EvidenceValidationError("expected_outcomes_met disagrees with observations")


def validate_evidence(payload: Any) -> None:
    """Validate one output handling evidence object; raise on any deviation."""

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
        raise EvidenceValidationError("fixture evidence must be labelled UNIT_FIXTURE")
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

    parser = argparse.ArgumentParser(prog="ai_spm_testbed.output_security")
    parser.add_argument(
        "--mode",
        choices=["paired", "secure", "insecure"],
        default="paired",
        help="Which fixtures to evaluate",
    )
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--run-id", default=None)
    args = parser.parse_args(argv)

    evidence = build_observations(mode=args.mode, run_id=args.run_id, manifest_path=args.manifest)
    print(json.dumps(evidence, indent=2))
    return 1 if evidence["execution_status"] == "ERROR" else 0


if __name__ == "__main__":
    raise SystemExit(main())