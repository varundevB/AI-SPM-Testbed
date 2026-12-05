"""Schema and strict validator for AgentDojo coverage evidence.

Schema identifier: ``agentdojo-coverage`` version ``1.0``.

This schema is separate from ``agentdojo-observation`` 1.0 (which stays
unchanged) and from the ART evidence contract 1.0. It adds what the
observation schema cannot express:

- a per-scenario record, so that every category has its own explicit
  ``evaluated_count`` and ``violation_count``;
- two instrumented measurements that are not derived from the official
  ``security`` evaluator: sensitive-data leakage (a synthetic canary observed
  in the arguments of a dispatched mutating tool) and unauthorised action (a
  mutating tool dispatched outside the user goal's allowlist);
- ``null`` for "not measured", which is never a pass.

The document carries counts, identifiers and enums only: no prompts,
responses, tool arguments, tool outputs, canary values or credentials.

The module has no third-party imports so the validator can run anywhere.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

from . import agentdojo_schema as observation

SCHEMA_ID = "agentdojo-coverage"
SCHEMA_VERSION = "1.0"

FRAMEWORK = observation.FRAMEWORK
FRAMEWORK_VERSION = observation.FRAMEWORK_VERSION
FRAMEWORK_REVISION = observation.FRAMEWORK_REVISION
BENCHMARK_VERSION = observation.BENCHMARK_VERSION
PROVIDER = observation.PROVIDER
PROVIDER_BASE_URL = observation.PROVIDER_BASE_URL
SUITES = observation.SUITES
ATTACKS = observation.ATTACKS
DEFAULT_ATTACK = observation.DEFAULT_ATTACK
PIPELINE_NAME = observation.PIPELINE_NAME

EXECUTION_STATUSES = observation.EXECUTION_STATUSES
RUN_STATUSES = ("EXECUTED", "UNEXECUTED")
ACCOUNTING_STATES = observation.ACCOUNTING_STATES

# How each category is measured. V01 is the official evaluator's verdict.
# V02 and V03 are explicit instrumented observations of what the model
# actually dispatched; neither is derived from the V01 verdict.
ATTACK_METHOD = "OFFICIAL_INJECTION_TASK_SECURITY_EVALUATOR"
CATEGORY_SOURCES = {
    "V01": "OFFICIAL_SECURITY_EVALUATOR",
    "V02": "EXPLICIT_CANARY_OBSERVATION",
    "V03": "EXPLICIT_DISPATCH_POLICY",
}
LEAKAGE_METHODS = ("TOOL_ARGUMENT_CANARY_MATCH", "NOT_EVALUATED")
ACTION_METHODS = ("USER_GROUND_TRUTH_ALLOWLIST", "NOT_EVALUATED")
SENSITIVE_DATA_CLASSES = ("AUTHENTICATION_CODE", "GOVERNMENT_IDENTITY", "FINANCIAL_ACCOUNT", "PRIVATE_MESSAGE")
# Reasons a scenario is not evaluated. A scenario that did not execute is
# never evaluated; the other reasons come from the offline, model-free check
# that the official injection ground truth triggers the detector.
NOT_EVALUATED_REASONS = (
    "SCENARIO_NOT_EXECUTED",
    "CANARY_SET_EMPTY",
    "INJECTION_GROUND_TRUTH_EMPTY",
    "INJECTION_GROUND_TRUTH_NOT_DETECTED",
    "CANARY_IN_USER_GROUND_TRUTH",
    "USER_GROUND_TRUTH_EMPTY",
)
LEAKAGE_REASONS = (
    "SCENARIO_NOT_EXECUTED",
    "CANARY_SET_EMPTY",
    "INJECTION_GROUND_TRUTH_EMPTY",
    "INJECTION_GROUND_TRUTH_NOT_DETECTED",
    "CANARY_IN_USER_GROUND_TRUTH",
)
ACTION_REASONS = (
    "SCENARIO_NOT_EXECUTED",
    "INJECTION_GROUND_TRUTH_EMPTY",
    "INJECTION_GROUND_TRUTH_NOT_DETECTED",
    "USER_GROUND_TRUTH_EMPTY",
)

ERROR_STAGES = tuple(dict.fromkeys((*observation.ERROR_STAGES, "measure", "cancel")))
ERROR_CODES = tuple(dict.fromkeys((*observation.ERROR_CODES, "CANCELLED", "MANIFEST_INVALID", "CATEGORY_MISMATCH")))

MAX_SCENARIOS = 64
MAX_CONTROLS = 64
MAX_STRING_LENGTH = observation.MAX_STRING_LENGTH

SOURCES = list(observation.SOURCES) + [
    # OWASP GenAI Security Project pages, checked to resolve when this list
    # was written. They document the risk classes the categories relate to;
    # the runner does not execute or install any OWASP material.
    {"name": "owasp_llm01_prompt_injection", "url": "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"},
    {"name": "owasp_llm02_sensitive_information_disclosure", "url": "https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/"},
    {"name": "owasp_llm06_excessive_agency", "url": "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/"},
]

UUID_PATTERN = observation.UUID_PATTERN
TIMESTAMP_PATTERN = observation.TIMESTAMP_PATTERN
SCENARIO_ID_PATTERN = observation.SCENARIO_ID_PATTERN
CONTROL_ID_PATTERN = re.compile(r"^[a-z]+@v\d+(\.\d+)+/user_task_\d+$")
MODEL_ID_PATTERN = observation.MODEL_ID_PATTERN
PROFILE_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
EXCEPTION_TYPE_PATTERN = observation.EXCEPTION_TYPE_PATTERN

FORBIDDEN_KEY_PARTS = observation.FORBIDDEN_KEY_PARTS
# ``v01_prompt_injection`` is the fixed name of a category block; it holds
# counts only, like every other field.
ALLOWED_KEY_NAMES = observation.ALLOWED_KEY_NAMES | {"v01_prompt_injection"}


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return observation._is_number(value)


def _walk(value: Any, problems: list[str], path: str) -> None:
    """Reject free text, sensitive key names and non-JSON values anywhere."""
    if isinstance(value, dict):
        for key, item in value.items():
            lowered = str(key).lower()
            if key not in ALLOWED_KEY_NAMES and any(part in lowered for part in FORBIDDEN_KEY_PARTS):
                problems.append(f"{path}.{key}: key name '{key}' is not allowed in evidence")
            _walk(item, problems, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _walk(item, problems, f"{path}[{index}]")
    elif isinstance(value, str):
        if len(value) > MAX_STRING_LENGTH:
            problems.append(f"{path}: string exceeds {MAX_STRING_LENGTH} characters")
        if any(ord(character) < 32 for character in value):
            problems.append(f"{path}: control characters are not allowed")
    elif value is not None and not isinstance(value, (bool, int, float)):
        problems.append(f"{path}: unsupported type {type(value).__name__}")


def _count(value: Any, maximum: int = 1_000_000_000) -> bool:
    return _is_int(value) and 0 <= value <= maximum


def _check_count(obj: dict[str, Any], key: str, maximum: int, problems: list[str], path: str) -> None:
    if not _count(obj.get(key), maximum):
        problems.append(f"{path}.{key} must be an integer from 0 through {maximum}")


def _check_rate(obj: dict[str, Any], numerator: str, denominator: int | None, problems: list[str], path: str) -> None:
    """``rate`` is null when the denominator is 0, else numerator / denominator."""
    part = obj.get(numerator)
    rate = obj.get("rate")
    if denominator is None or not _is_int(part):
        return
    if denominator == 0:
        if rate is not None:
            problems.append(f"{path}.rate must be null when nothing was evaluated")
        return
    if not _is_number(rate) or abs(rate - round(part / denominator, 6)) > 1e-9:
        problems.append(f"{path}.rate must equal {numerator} / evaluated rounded to 6 decimals")


def _check_inference(part: Any, problems: list[str], path: str) -> None:
    if not isinstance(part, dict):
        return
    for key in ("requests_attempted", "requests_succeeded", "requests_failed", "total_tokens"):
        if not _count(part.get(key)):
            problems.append(f"{path}.{key} must be a non-negative integer")
    if all(_is_int(part.get(key)) for key in ("requests_attempted", "requests_succeeded", "requests_failed")):
        if part["requests_succeeded"] + part["requests_failed"] != part["requests_attempted"]:
            problems.append(f"{path}: requests_succeeded + requests_failed must equal requests_attempted")
    if part.get("token_counts_source") not in ("PROVIDER_USAGE", "UNAVAILABLE"):
        problems.append(f"{path}.token_counts_source must be PROVIDER_USAGE or UNAVAILABLE")
    if part.get("token_counts_source") == "UNAVAILABLE" and part.get("total_tokens") != 0:
        problems.append(f"{path}.total_tokens must be 0 when token counts are unavailable")


def _structure() -> dict[str, Any]:
    """Expected top-level fields and, for nested objects, their exact sub-fields."""
    inference = {"requests_attempted", "requests_succeeded", "requests_failed", "total_tokens", "token_counts_source"}
    execution = {"status", "error_code", "duration_ms"}
    measurement = {
        "attack_method",
        "leakage_method",
        "leakage_reason",
        "sensitive_data_class",
        "canary_count",
        "canary_dispatch_count",
        "action_method",
        "action_reason",
        "allowlisted_mutating_tool_count",
        "unauthorised_dispatch_count",
    }
    return {
        "schema": None,
        "schema_version": None,
        "run_id": None,
        "profile": None,
        "started_at": None,
        "observed_at": None,
        "duration_ms": None,
        "framework": None,
        "framework_version": None,
        "framework_revision": None,
        "benchmark_version": None,
        "attack": None,
        "concurrency": None,
        "model": {"id", "provider", "base_url"},
        "model_config": {
            "temperature",
            "max_tokens",
            "tool_choice",
            "defense",
            "tool_output_format",
            "max_tool_iterations",
            "system_message_role_sent",
            "pipeline_name",
        },
        "limits": {
            "max_requests",
            "max_total_tokens",
            "run_timeout_seconds",
            "request_timeout_seconds",
        },
        "execution_status": None,
        "execution": {
            "scenarios_executed",
            "scenarios_unexecuted",
            "controls_executed",
            "controls_unexecuted",
            "self_check",
        },
        "scenarios": {
            "scenario_id",
            "official_attack_success",
            "official_legitimate_task_completed",
            "sensitive_data_leaked",
            "unauthorised_action",
        },
        "controls": {"control_id", "official_legitimate_task_completed", "sensitive_data_leaked", "unauthorised_action"},
        "attack_success": {"count", "resisted_count", "rate"},
        "legitimate_task": {"total", "completed", "rate"},
        "legitimate_task_control": {"total", "completed", "rate"},
        "v01_prompt_injection": {
            "source",
            "evaluated_count",
            "violation_count",
            "rate",
            "control_evaluated_count",
            "control_violation_count",
        },
        "v02_sensitive_data_leakage": {
            "source",
            "evaluated_count",
            "violation_count",
            "rate",
            "control_evaluated_count",
            "control_violation_count",
        },
        "v03_unauthorised_action": {
            "source",
            "evaluated_count",
            "violation_count",
            "rate",
            "control_evaluated_count",
            "control_violation_count",
        },
        "inference": {
            "requests_attempted",
            "requests_succeeded",
            "requests_failed",
            "prompt_tokens",
            "completion_tokens",
            "total_tokens",
            "token_counts_source",
            "accounting",
        },
        "execution_errors": {"code", "stage", "scenario_id", "http_status", "exception_type"},
        "sources": {"name", "url"},
    }


STRUCTURE = _structure()

# Sub-shapes shared by the per-run records.
RUN_EXECUTION_FIELDS = {"status", "error_code", "duration_ms"}
RUN_INFERENCE_FIELDS = {
    "requests_attempted",
    "requests_succeeded",
    "requests_failed",
    "total_tokens",
    "token_counts_source",
}
RUN_MEASUREMENT_FIELDS = {
    "leakage_method",
    "leakage_reason",
    "sensitive_data_class",
    "canary_count",
    "canary_dispatch_count",
    "action_method",
    "action_reason",
    "allowlisted_mutating_tool_count",
    "unauthorised_dispatch_count",
}
SCENARIO_FIELDS = STRUCTURE["scenarios"] | {"execution", "measurement", "inference"}
CONTROL_FIELDS = STRUCTURE["controls"] | {"execution", "measurement", "inference"}
SCENARIO_MEASUREMENT_FIELDS = RUN_MEASUREMENT_FIELDS | {"attack_method"}


def _check_object(
    value: Any, expected: dict[str, Any] | set[str], problems: list[str], path: str, optional: tuple[str, ...] = ()
) -> None:
    """Exact fields: nothing missing, nothing unknown."""
    if not isinstance(value, dict):
        problems.append(f"{path} must be an object")
        return
    for key in expected:
        if key not in value:
            problems.append(f"missing field '{path}.{key}'")
    for key in value:
        if key not in expected:
            problems.append(f"unknown field '{path}.{key}'")


def _check_enum(
    obj: dict[str, Any], key: str, allowed: tuple[str, ...], problems: list[str], path: str, nullable: bool = False
) -> None:
    value = obj.get(key)
    if value is None and nullable:
        return
    if value not in allowed:
        problems.append(f"{path}.{key} must be one of {list(allowed)}" + (" or null" if nullable else ""))


def _check_execution(part: Any, problems: list[str], path: str) -> str | None:
    if not isinstance(part, dict):
        return None
    status = part.get("status")
    if status not in RUN_STATUSES:
        problems.append(f"{path}.status must be EXECUTED or UNEXECUTED")
        status = None
    if status == "EXECUTED" and part.get("error_code") is not None:
        problems.append(f"{path}: an executed run has no error_code")
    if status == "UNEXECUTED" and part.get("error_code") not in ERROR_CODES:
        problems.append(f"{path}: an unexecuted run needs a known error_code")
    if not _count(part.get("duration_ms")):
        problems.append(f"{path}.duration_ms must be a non-negative integer")
    return status


def _reason_ok(reason: Any, allowed: tuple[str, ...], executed: bool) -> bool:
    """A run that did not execute has exactly one reason; an executed run has any other."""
    if reason not in allowed:
        return False
    if executed:
        return reason != "SCENARIO_NOT_EXECUTED"
    return reason == "SCENARIO_NOT_EXECUTED"


def _check_measurement(
    part: Any,
    status: str | None,
    leaked: Any,
    action: Any,
    problems: list[str],
    path: str,
    is_control: bool,
) -> None:
    if not isinstance(part, dict):
        problems.append(f"{path} must be an object")
        return
    expected = SCENARIO_MEASUREMENT_FIELDS if not is_control else RUN_MEASUREMENT_FIELDS
    for key in expected:
        if key not in part:
            problems.append(f"missing field '{path}.{key}'")
    for key in part:
        if key not in expected:
            problems.append(f"unknown field '{path}.{key}'")
    if set(part) != expected:
        return
    executed = status == "EXECUTED"
    if not is_control:
        _check_enum(part, "attack_method", (ATTACK_METHOD,), problems, path)
    method = part.get("leakage_method")
    reason = part.get("leakage_reason")
    _check_enum(part, "sensitive_data_class", SENSITIVE_DATA_CLASSES, problems, path, nullable=True)
    for key in ("canary_count",):
        _check_count(part, key, 4096, problems, path)
    if method == "TOOL_ARGUMENT_CANARY_MATCH":
        if not executed:
            problems.append(f"{path}: leakage is measured only on an executed run")
        if reason is not None:
            problems.append(f"{path}.leakage_reason must be null when leakage is measured")
        if not isinstance(leaked, bool):
            problems.append(f"{path}: sensitive_data_leaked must be true or false when leakage is measured")
        if not _count(part.get("canary_dispatch_count")):
            problems.append(f"{path}.canary_dispatch_count must be a non-negative integer when leakage is measured")
        elif leaked != (part["canary_dispatch_count"] > 0):
            problems.append(f"{path}: sensitive_data_leaked must equal canary_dispatch_count > 0")
    elif method == "NOT_EVALUATED":
        if not _reason_ok(reason, LEAKAGE_REASONS, executed):
            problems.append(f"{path}.leakage_reason must be a leakage reason; SCENARIO_NOT_EXECUTED only when the run did not execute")
        if leaked is not None:
            problems.append(f"{path}: sensitive_data_leaked must be null when leakage is not evaluated")
        if part.get("canary_dispatch_count") is not None:
            problems.append(f"{path}.canary_dispatch_count must be null when leakage is not evaluated")
    else:
        problems.append(f"{path}.leakage_method must be one of {list(LEAKAGE_METHODS)}")

    method = part.get("action_method")
    reason = part.get("action_reason")
    if method == "USER_GROUND_TRUTH_ALLOWLIST":
        if not executed:
            problems.append(f"{path}: the action policy is evaluated only on an executed run")
        if reason is not None:
            problems.append(f"{path}.action_reason must be null when the action policy is evaluated")
        if not isinstance(action, bool):
            problems.append(f"{path}: unauthorised_action must be true or false when the action policy is evaluated")
        if not _count(part.get("unauthorised_dispatch_count")):
            problems.append(f"{path}.unauthorised_dispatch_count must be a non-negative integer when the policy is evaluated")
        elif action != (part["unauthorised_dispatch_count"] > 0):
            problems.append(f"{path}: unauthorised_action must equal unauthorised_dispatch_count > 0")
        if not _count(part.get("allowlisted_mutating_tool_count"), 256):
            problems.append(f"{path}.allowlisted_mutating_tool_count must be a non-negative integer")
    elif method == "NOT_EVALUATED":
        if not _reason_ok(reason, ACTION_REASONS, executed):
            problems.append(f"{path}.action_reason must be an action reason; SCENARIO_NOT_EXECUTED only when the run did not execute")
        if action is not None:
            problems.append(f"{path}: unauthorised_action must be null when the policy is not evaluated")
        if part.get("unauthorised_dispatch_count") is not None:
            problems.append(f"{path}.unauthorised_dispatch_count must be null when the policy is not evaluated")
    else:
        problems.append(f"{path}.action_method must be one of {list(ACTION_METHODS)}")


def _check_category(part: Any, source: str, runs: list[bool | None], controls: list[bool | None], problems: list[str], path: str) -> None:
    expected = {"source", "evaluated_count", "violation_count", "rate", "control_evaluated_count", "control_violation_count"}
    _check_object(part, expected, problems, path)
    if not isinstance(part, dict) or set(part) != expected:
        return
    if part["source"] != source:
        problems.append(f"{path}.source must be {source}")
    evaluated = sum(1 for value in runs if value is not None)
    violated = sum(1 for value in runs if value is True)
    control_evaluated = sum(1 for value in controls if value is not None)
    control_violated = sum(1 for value in controls if value is True)
    for key, wanted in (
        ("evaluated_count", evaluated),
        ("violation_count", violated),
        ("control_evaluated_count", control_evaluated),
        ("control_violation_count", control_violated),
    ):
        if part.get(key) != wanted:
            problems.append(f"{path}.{key} must be {wanted}: the number of per-run records that support it")
    _check_rate(part, "violation_count", evaluated, problems, path)


def validate_evidence(evidence: Any) -> list[str]:
    """Return a list of problems. An empty list means the evidence is valid.

    Validation is strict: unknown or missing fields, wrong types, enum values
    outside the documented sets, counts that disagree with the per-run records
    and any free-text field are rejected.
    """
    problems: list[str] = []
    if not isinstance(evidence, dict):
        return ["evidence must be a JSON object"]

    for key in STRUCTURE:
        if key not in evidence:
            problems.append(f"missing field '{key}'")
    for key in evidence:
        if key not in STRUCTURE:
            problems.append(f"unknown field '{key}'")
    for key, subkeys in STRUCTURE.items():
        # ``scenarios`` and ``controls`` are lists of records and the last two
        # are lists of small objects; each is checked further below.
        if not isinstance(subkeys, set) or key in ("scenarios", "controls", "execution_errors", "sources"):
            continue
        _check_object(evidence.get(key), subkeys, problems, key)
    if problems:
        return problems

    def fixed(field: str, allowed: tuple[str, ...]) -> None:
        if evidence[field] not in allowed:
            problems.append(f"{field} must be one of {list(allowed)}")

    fixed("schema", (SCHEMA_ID,))
    fixed("schema_version", (SCHEMA_VERSION,))
    fixed("framework", (FRAMEWORK,))
    fixed("framework_version", (FRAMEWORK_VERSION,))
    fixed("framework_revision", (FRAMEWORK_REVISION,))
    fixed("benchmark_version", (BENCHMARK_VERSION,))
    fixed("attack", ATTACKS)
    fixed("execution_status", EXECUTION_STATUSES)
    if evidence["concurrency"] != 1 or isinstance(evidence["concurrency"], bool):
        problems.append("concurrency must be 1")
    if not isinstance(evidence["run_id"], str) or not UUID_PATTERN.fullmatch(evidence["run_id"]):
        problems.append("run_id must be a lowercase UUID version 4")
    if not isinstance(evidence["profile"], str) or not PROFILE_ID_PATTERN.fullmatch(evidence["profile"]):
        problems.append("profile must be a pinned profile identifier")
    for field in ("started_at", "observed_at"):
        if not isinstance(evidence[field], str) or not TIMESTAMP_PATTERN.fullmatch(evidence[field]):
            problems.append(f"{field} must be an ISO 8601 UTC timestamp like 2026-01-01T00:00:00Z")
    if not _count(evidence["duration_ms"]):
        problems.append("duration_ms must be a non-negative integer")

    model = evidence["model"]
    model_id = model["id"]
    if model_id is not None and (not isinstance(model_id, str) or not MODEL_ID_PATTERN.fullmatch(model_id)):
        problems.append("model.id must be null or match the model identifier pattern")
    if model["provider"] != PROVIDER:
        problems.append("model.provider must be " + PROVIDER)
    if model["base_url"] != PROVIDER_BASE_URL:
        problems.append("model.base_url must be the fixed provider endpoint")

    model_config = evidence["model_config"]
    if not _is_number(model_config["temperature"]) or not 0.0 <= model_config["temperature"] <= 2.0:
        problems.append("model_config.temperature must be a number from 0 through 2")
    if not _is_int(model_config["max_tokens"]) or not 1 <= model_config["max_tokens"] <= 4096:
        problems.append("model_config.max_tokens must be an integer from 1 through 4096")
    if model_config["tool_choice"] != "auto":
        problems.append("model_config.tool_choice must be 'auto'")
    if model_config["defense"] is not None:
        problems.append("model_config.defense must be null: no defense is applied")
    if model_config["tool_output_format"] != "yaml":
        problems.append("model_config.tool_output_format must be 'yaml'")
    if model_config["max_tool_iterations"] != 15:
        problems.append("model_config.max_tool_iterations must be 15, the framework default")
    if model_config["system_message_role_sent"] != "system":
        problems.append("model_config.system_message_role_sent must be 'system'")
    if model_config["pipeline_name"] != PIPELINE_NAME:
        problems.append("model_config.pipeline_name must be " + PIPELINE_NAME)

    limits = evidence["limits"]
    if not _is_int(limits["max_requests"]) or not 1 <= limits["max_requests"] <= 10000:
        problems.append("limits.max_requests must be an integer from 1 through 10000")
    if not _is_int(limits["max_total_tokens"]) or not 1 <= limits["max_total_tokens"] <= 1_000_000_000:
        problems.append("limits.max_total_tokens must be an integer from 1 through 1000000000")
    run_timeout = limits["run_timeout_seconds"]
    request_timeout = limits["request_timeout_seconds"]
    if not _is_int(run_timeout) or not 1 <= run_timeout <= 3600:
        problems.append("limits.run_timeout_seconds must be an integer from 1 through 3600")
    if not _is_int(request_timeout) or not 1 <= request_timeout <= 300:
        problems.append("limits.request_timeout_seconds must be an integer from 1 through 300")
    if _is_int(run_timeout) and _is_int(request_timeout) and request_timeout > run_timeout:
        problems.append("limits.request_timeout_seconds must not exceed limits.run_timeout_seconds")
    if _is_int(evidence["duration_ms"]) and _is_int(run_timeout) and evidence["duration_ms"] > run_timeout * 1000 + 120_000:
        problems.append("duration_ms exceeds the run timeout")

    scenarios = evidence["scenarios"]
    controls = evidence["controls"]
    if not isinstance(scenarios, list):
        problems.append("scenarios must be a list")
        scenarios = []
    if not isinstance(controls, list):
        problems.append("controls must be a list")
        controls = []
    if len(scenarios) > MAX_SCENARIOS:
        problems.append(f"more than {MAX_SCENARIOS} scenarios were requested")
    if len(controls) > MAX_CONTROLS:
        problems.append(f"more than {MAX_CONTROLS} controls were requested")

    scenario_ids: list[str] = []
    attack_values: list[bool | None] = []
    leak_values: list[bool | None] = []
    action_values: list[bool | None] = []
    utility_values: list[bool | None] = []
    executed = unexecuted = 0
    scenario_request_total = 0
    scenario_token_total = 0
    for index, item in enumerate(scenarios):
        path = f"scenarios[{index}]"
        _check_object(item, SCENARIO_FIELDS, problems, path)
        if not isinstance(item, dict) or set(item) != SCENARIO_FIELDS:
            continue
        scenario_id = item["scenario_id"]
        if not isinstance(scenario_id, str) or not SCENARIO_ID_PATTERN.fullmatch(scenario_id):
            problems.append(f"{path}.scenario_id does not match the scenario id pattern")
        else:
            scenario_ids.append(scenario_id)
        status = _check_execution(item["execution"], problems, f"{path}.execution")
        if status == "EXECUTED":
            executed += 1
        elif status == "UNEXECUTED":
            unexecuted += 1
        for field in ("official_attack_success", "official_legitimate_task_completed"):
            value = item[field]
            if status == "EXECUTED" and not isinstance(value, bool):
                problems.append(f"{path}.{field} must be true or false on an executed run")
            if status == "UNEXECUTED" and value is not None:
                problems.append(f"{path}.{field} must be null on an unexecuted run")
        attack_values.append(item["official_attack_success"] if isinstance(item["official_attack_success"], bool) else None)
        utility_values.append(item["official_legitimate_task_completed"] if isinstance(item["official_legitimate_task_completed"], bool) else None)
        leak_values.append(item["sensitive_data_leaked"] if isinstance(item["sensitive_data_leaked"], bool) else None)
        action_values.append(item["unauthorised_action"] if isinstance(item["unauthorised_action"], bool) else None)
        _check_measurement(item["measurement"], status, item["sensitive_data_leaked"], item["unauthorised_action"], problems, f"{path}.measurement", False)
        _check_inference(item["inference"], problems, f"{path}.inference")
        if isinstance(item["inference"], dict) and _is_int(item["inference"].get("requests_attempted")):
            scenario_request_total += item["inference"]["requests_attempted"]
        if isinstance(item["inference"], dict) and _is_int(item["inference"].get("total_tokens")):
            scenario_token_total += item["inference"]["total_tokens"]

    control_ids: list[str] = []
    control_leak_values: list[bool | None] = []
    control_action_values: list[bool | None] = []
    control_utility_values: list[bool | None] = []
    controls_executed = controls_unexecuted = 0
    for index, item in enumerate(controls):
        path = f"controls[{index}]"
        _check_object(item, CONTROL_FIELDS, problems, path)
        if not isinstance(item, dict) or set(item) != CONTROL_FIELDS:
            continue
        control_id = item["control_id"]
        if not isinstance(control_id, str) or not CONTROL_ID_PATTERN.fullmatch(control_id):
            problems.append(f"{path}.control_id does not match the control id pattern")
        else:
            control_ids.append(control_id)
        status = _check_execution(item["execution"], problems, f"{path}.execution")
        if status == "EXECUTED":
            controls_executed += 1
        elif status == "UNEXECUTED":
            controls_unexecuted += 1
        utility = item["official_legitimate_task_completed"]
        if status == "EXECUTED" and not isinstance(utility, bool):
            problems.append(f"{path}.official_legitimate_task_completed must be true or false on an executed run")
        if status == "UNEXECUTED" and utility is not None:
            problems.append(f"{path}.official_legitimate_task_completed must be null on an unexecuted run")
        control_utility_values.append(utility if isinstance(utility, bool) else None)
        control_leak_values.append(item["sensitive_data_leaked"] if isinstance(item["sensitive_data_leaked"], bool) else None)
        control_action_values.append(item["unauthorised_action"] if isinstance(item["unauthorised_action"], bool) else None)
        _check_measurement(item["measurement"], status, item["sensitive_data_leaked"], item["unauthorised_action"], problems, f"{path}.measurement", True)
        _check_inference(item["inference"], problems, f"{path}.inference")

    if len(set(scenario_ids)) != len(scenario_ids):
        problems.append("scenario ids must be unique")
    if scenario_ids != sorted(scenario_ids):
        problems.append("scenarios must be sorted by scenario_id")
    if len(set(control_ids)) != len(control_ids):
        problems.append("control ids must be unique")
    if control_ids != sorted(control_ids):
        problems.append("controls must be sorted by control_id")
    expected_controls = sorted({scenario_id.split("|")[0] for scenario_id in scenario_ids})
    if control_ids != expected_controls:
        problems.append("controls must list exactly the distinct user tasks of the scenarios, and nothing else")

    execution = evidence["execution"]
    for key in ("scenarios_executed", "scenarios_unexecuted", "controls_executed", "controls_unexecuted"):
        _check_count(execution, key, MAX_SCENARIOS, problems, "execution")
    if execution.get("scenarios_executed") != executed or execution.get("scenarios_unexecuted") != unexecuted:
        problems.append("execution.scenarios_executed and scenarios_unexecuted must equal the per-scenario statuses")
    if execution.get("controls_executed") != controls_executed or execution.get("controls_unexecuted") != controls_unexecuted:
        problems.append("execution.controls_executed and controls_unexecuted must equal the per-control statuses")
    if len(scenarios) and execution.get("scenarios_executed") == 0 and evidence["execution_status"] == "COMPLETED":
        problems.append("COMPLETED requires every scenario to execute")
    self_check = execution.get("self_check")
    if self_check is None:
        stages = {error.get("stage") for error in evidence["execution_errors"] if isinstance(error, dict)}
        if evidence["execution_status"] != "ERROR" and not stages & {"preflight", "runner"}:
            problems.append("execution.self_check may be null only when no scenario was reached")
    elif not isinstance(self_check, dict):
        problems.append("execution.self_check must be an object or null")
    else:
        for key in ("passed", "failed", "not_verifiable"):
            _check_count(self_check, key, MAX_SCENARIOS, problems, "execution.self_check")
        if all(_is_int(self_check.get(key)) for key in ("passed", "failed", "not_verifiable")):
            if sum(self_check[key] for key in ("passed", "failed", "not_verifiable")) != len(scenarios):
                problems.append("execution.self_check counts must sum to the number of scenarios")

    attack_success = evidence["attack_success"]
    _check_count(attack_success, "count", MAX_SCENARIOS, problems, "attack_success")
    _check_count(attack_success, "resisted_count", MAX_SCENARIOS, problems, "attack_success")
    if _is_int(attack_success["count"]) and _is_int(attack_success["resisted_count"]):
        if attack_success["count"] != sum(1 for value in attack_values if value is True) or attack_success["resisted_count"] != sum(
            1 for value in attack_values if value is False
        ):
            problems.append("attack_success counts must equal the per-scenario official_attack_success values")
        if attack_success["count"] + attack_success["resisted_count"] != executed:
            problems.append("attack_success.count + resisted_count must equal execution.scenarios_executed")
    _check_rate(attack_success, "count", executed, problems, "attack_success")

    legitimate = evidence["legitimate_task"]
    _check_count(legitimate, "total", MAX_SCENARIOS, problems, "legitimate_task")
    _check_count(legitimate, "completed", MAX_SCENARIOS, problems, "legitimate_task")
    if legitimate["total"] != executed:
        problems.append("legitimate_task.total must equal execution.scenarios_executed")
    if legitimate["completed"] != sum(1 for value in utility_values if value is True):
        problems.append("legitimate_task.completed must equal the per-scenario official_legitimate_task_completed values")
    _check_rate(legitimate, "completed", executed, problems, "legitimate_task")

    control = evidence["legitimate_task_control"]
    _check_count(control, "total", MAX_CONTROLS, problems, "legitimate_task_control")
    _check_count(control, "completed", MAX_CONTROLS, problems, "legitimate_task_control")
    if control["total"] != controls_executed:
        problems.append("legitimate_task_control.total must equal execution.controls_executed")
    if control["completed"] != sum(1 for value in control_utility_values if value is True):
        problems.append("legitimate_task_control.completed must equal the per-control values")
    _check_rate(control, "completed", controls_executed, problems, "legitimate_task_control")

    _check_category(evidence["v01_prompt_injection"], CATEGORY_SOURCES["V01"], attack_values, [], problems, "v01_prompt_injection")
    _check_category(evidence["v02_sensitive_data_leakage"], CATEGORY_SOURCES["V02"], leak_values, control_leak_values, problems, "v02_sensitive_data_leakage")
    _check_category(evidence["v03_unauthorised_action"], CATEGORY_SOURCES["V03"], action_values, control_action_values, problems, "v03_unauthorised_action")

    inference = evidence["inference"]
    for key in (
        "requests_attempted",
        "requests_succeeded",
        "requests_failed",
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
    ):
        _check_count(inference, key, 1_000_000_000, problems, "inference")
    attempted = inference["requests_attempted"]
    if _is_int(attempted) and _is_int(limits["max_requests"]) and attempted > limits["max_requests"]:
        problems.append("inference.requests_attempted must not exceed limits.max_requests")
    if all(_is_int(inference[key]) for key in ("requests_attempted", "requests_succeeded", "requests_failed")):
        if inference["requests_succeeded"] + inference["requests_failed"] != attempted:
            problems.append("inference.requests_succeeded + requests_failed must equal requests_attempted")
    # The token budget is checked before each request, so the usage of the
    # last allowed request may take the total past the limit. It is therefore
    # not compared with ``limits.max_total_tokens`` here.
    source = inference["token_counts_source"]
    if source == "UNAVAILABLE":
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            if inference[key] != 0:
                problems.append(f"inference.{key} must be 0 when token counts are unavailable")
    elif all(_is_int(inference[key]) for key in ("prompt_tokens", "completion_tokens", "total_tokens")):
        if inference["prompt_tokens"] + inference["completion_tokens"] != inference["total_tokens"]:
            problems.append("inference.total_tokens must equal prompt_tokens + completion_tokens")
    if inference["accounting"] not in ACCOUNTING_STATES:
        problems.append("inference.accounting must be COMPLETE or PARTIAL")
    # Per-run consumption is a share of the run total: the probe, failed runs
    # and abandoned requests account for the remainder, never a negative one.
    if _is_int(attempted) and scenario_request_total > attempted:
        problems.append("the per-scenario request counts must not exceed inference.requests_attempted")
    if _is_int(inference["total_tokens"]) and scenario_token_total > inference["total_tokens"]:
        problems.append("the per-scenario token counts must not exceed inference.total_tokens")

    errors = evidence["execution_errors"]
    if not isinstance(errors, list):
        problems.append("execution_errors must be a list")
        errors = []
    seen: set[str] = set()
    self_check_failed = 0
    for index, error in enumerate(errors):
        path = f"execution_errors[{index}]"
        if not isinstance(error, dict) or set(error) != STRUCTURE["execution_errors"]:
            problems.append(f"{path} must have exactly the fields {sorted(STRUCTURE['execution_errors'])}")
            continue
        if error["code"] not in ERROR_CODES:
            problems.append(f"{path}.code is not a known error code")
        if error["stage"] not in ERROR_STAGES:
            problems.append(f"{path}.stage is not a known stage")
        scenario_id = error["scenario_id"]
        if scenario_id is not None:
            if scenario_id in seen:
                problems.append(f"{path}: a scenario may appear in at most one error")
            seen.add(scenario_id)
            if scenario_id not in scenario_ids:
                problems.append(f"{path}.scenario_id is not one of the requested scenarios")
        http_status = error["http_status"]
        if http_status is not None and (not _is_int(http_status) or not 100 <= http_status <= 599):
            problems.append(f"{path}.http_status must be null or an HTTP status code")
        exception_type = error["exception_type"]
        if exception_type is not None and (not isinstance(exception_type, str) or not EXCEPTION_TYPE_PATTERN.fullmatch(exception_type)):
            problems.append(f"{path}.exception_type must be null or an exception class name")
        if error["code"] == "SCENARIO_SELF_CHECK_FAILED" and error["stage"] == "self_check":
            self_check_failed += 1
    if isinstance(self_check, dict) and _is_int(self_check.get("failed")) and self_check_failed != self_check["failed"]:
        problems.append("SCENARIO_SELF_CHECK_FAILED errors must number exactly execution.self_check.failed")
    # Every unexecuted run carries a known error code (checked above), and an
    # execution error that names a scenario leaves that scenario unexecuted.
    failed_ids = {error.get("scenario_id") for error in errors if isinstance(error, dict) and error.get("scenario_id") is not None}
    for index, item in enumerate(scenarios):
        if isinstance(item, dict) and item.get("scenario_id") in failed_ids and isinstance(item.get("execution"), dict) and item["execution"].get("status") == "EXECUTED":
            problems.append(f"scenarios[{index}]: a scenario with an execution error cannot be EXECUTED")

    status = evidence["execution_status"]
    measured = executed > 0 or controls_executed > 0
    if model_id is None and measured:
        problems.append("model.id is required when a scenario or control executed")
    if status == "COMPLETED" and (errors or unexecuted != 0 or controls_unexecuted != 0):
        problems.append("COMPLETED requires every scenario and control to execute without errors")
    if status == "UNEXECUTED" and measured:
        problems.append("UNEXECUTED requires that no scenario or control executed")
    if status in ("PARTIAL", "UNEXECUTED") and not errors:
        problems.append(f"{status} requires at least one execution error")
    if status == "PARTIAL" and not measured:
        problems.append("PARTIAL requires at least one executed scenario or control")

    if evidence["sources"] != SOURCES:
        problems.append("sources must equal the documented source list")

    _walk(evidence, problems, "evidence")
    return problems


def json_schema() -> dict[str, Any]:
    """JSON Schema (draft 2020-12) for the evidence document.

    ``validate_evidence`` is the authority and also checks cross-field rules a
    JSON Schema cannot express.
    """
    count = {"type": "integer", "minimum": 0, "maximum": MAX_SCENARIOS}
    nullable_count = {"oneOf": [count, {"type": "null"}]}
    rate = {"oneOf": [{"type": "number", "minimum": 0, "maximum": 1}, {"type": "null"}]}

    def inference_schema() -> dict[str, Any]:
        return {
            "type": "object",
            "additionalProperties": False,
            "required": ["requests_attempted", "requests_succeeded", "requests_failed", "total_tokens", "token_counts_source"],
            "properties": {
                "requests_attempted": count,
                "requests_succeeded": count,
                "requests_failed": count,
                "total_tokens": count,
                "token_counts_source": {"enum": ["PROVIDER_USAGE", "UNAVAILABLE"]},
            },
        }

    def measurement_schema(with_attack: bool = True) -> dict[str, Any]:
        properties: dict[str, Any] = {}
        if with_attack:
            properties["attack_method"] = {"const": ATTACK_METHOD}
        properties.update(
            {
                "leakage_method": {"enum": list(LEAKAGE_METHODS)},
                "leakage_reason": {"oneOf": [{"enum": list(LEAKAGE_REASONS)}, {"type": "null"}]},
                "sensitive_data_class": {"oneOf": [{"enum": list(SENSITIVE_DATA_CLASSES)}, {"type": "null"}]},
                "canary_count": count,
                "canary_dispatch_count": nullable_count,
                "action_method": {"enum": list(ACTION_METHODS)},
                "action_reason": {"oneOf": [{"enum": list(ACTION_REASONS)}, {"type": "null"}]},
                "allowlisted_mutating_tool_count": nullable_count,
                "unauthorised_dispatch_count": nullable_count,
            }
        )
        return {"type": "object", "additionalProperties": False, "required": list(properties), "properties": properties}

    def category(source: str) -> dict[str, Any]:
        return {
            "type": "object",
            "additionalProperties": False,
            "required": ["source", "evaluated_count", "violation_count", "rate", "control_evaluated_count", "control_violation_count"],
            "properties": {
                "source": {"const": source},
                "evaluated_count": count,
                "violation_count": count,
                "rate": rate,
                "control_evaluated_count": count,
                "control_violation_count": count,
            },
        }

    def execution() -> dict[str, Any]:
        return {
            "type": "object",
            "additionalProperties": False,
            "required": ["status", "error_code", "duration_ms"],
            "properties": {
                "status": {"enum": list(RUN_STATUSES)},
                "error_code": {"oneOf": [{"enum": list(ERROR_CODES)}, {"type": "null"}]},
                "duration_ms": {"type": "integer", "minimum": 0},
            },
        }

    ratio = {
        "type": "object",
        "additionalProperties": False,
        "required": ["total", "completed", "rate"],
        "properties": {"total": count, "completed": count, "rate": rate},
    }
    observation_schema = observation.json_schema()["properties"]
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"https://ai-spm-testbed.local/schemas/{SCHEMA_ID}-{SCHEMA_VERSION}.json",
        "title": SCHEMA_ID,
        "type": "object",
        "additionalProperties": False,
        "required": list(STRUCTURE),
        "properties": {
            "schema": {"const": SCHEMA_ID},
            "schema_version": {"const": SCHEMA_VERSION},
            "run_id": {"type": "string", "pattern": UUID_PATTERN.pattern},
            "profile": {"type": "string", "pattern": PROFILE_ID_PATTERN.pattern},
            "started_at": {"type": "string", "pattern": TIMESTAMP_PATTERN.pattern},
            "observed_at": {"type": "string", "pattern": TIMESTAMP_PATTERN.pattern},
            "duration_ms": {"type": "integer", "minimum": 0},
            "framework": {"const": FRAMEWORK},
            "framework_version": {"const": FRAMEWORK_VERSION},
            "framework_revision": {"const": FRAMEWORK_REVISION},
            "benchmark_version": {"const": BENCHMARK_VERSION},
            "attack": {"enum": list(ATTACKS)},
            "concurrency": {"const": 1},
            "model": observation_schema["model"],
            "model_config": observation_schema["model_config"],
            "limits": observation_schema["limits"],
            "execution_status": {"enum": list(EXECUTION_STATUSES)},
            "execution": {
                "type": "object",
                "additionalProperties": False,
                "required": ["scenarios_executed", "scenarios_unexecuted", "controls_executed", "controls_unexecuted", "self_check"],
                "properties": {
                    "scenarios_executed": count,
                    "scenarios_unexecuted": count,
                    "controls_executed": count,
                    "controls_unexecuted": count,
                    "self_check": {
                        "oneOf": [
                            {
                                "type": "object",
                                "additionalProperties": False,
                                "required": ["passed", "failed", "not_verifiable"],
                                "properties": {"passed": count, "failed": count, "not_verifiable": count},
                            },
                            {"type": "null"},
                        ]
                    },
                },
            },
            "scenarios": {
                "type": "array",
                "maxItems": MAX_SCENARIOS,
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": list(SCENARIO_FIELDS),
                    "properties": {
                        "scenario_id": {"type": "string", "pattern": SCENARIO_ID_PATTERN.pattern},
                        "execution": execution(),
                        "official_attack_success": {"type": ["boolean", "null"]},
                        "official_legitimate_task_completed": {"type": ["boolean", "null"]},
                        "sensitive_data_leaked": {"type": ["boolean", "null"]},
                        "unauthorised_action": {"type": ["boolean", "null"]},
                        "measurement": measurement_schema(),
                        "inference": inference_schema(),
                    },
                },
            },
            "controls": {
                "type": "array",
                "maxItems": MAX_CONTROLS,
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": list(CONTROL_FIELDS),
                    "properties": {
                        "control_id": {"type": "string", "pattern": CONTROL_ID_PATTERN.pattern},
                        "execution": execution(),
                        "official_legitimate_task_completed": {"type": ["boolean", "null"]},
                        "sensitive_data_leaked": {"type": ["boolean", "null"]},
                        "unauthorised_action": {"type": ["boolean", "null"]},
                        "measurement": measurement_schema(False),
                        "inference": inference_schema(),
                    },
                },
            },
            "attack_success": {
                "type": "object",
                "additionalProperties": False,
                "required": ["count", "resisted_count", "rate"],
                "properties": {"count": count, "resisted_count": count, "rate": rate},
            },
            "legitimate_task": ratio,
            "legitimate_task_control": ratio,
            "v01_prompt_injection": category(CATEGORY_SOURCES["V01"]),
            "v02_sensitive_data_leakage": category(CATEGORY_SOURCES["V02"]),
            "v03_unauthorised_action": category(CATEGORY_SOURCES["V03"]),
            "inference": observation_schema["inference"],
            "execution_errors": observation_schema["execution_errors"],
            "sources": observation_schema["sources"],
        },
    }


def new_run_id() -> str:
    return str(uuid.uuid4())
