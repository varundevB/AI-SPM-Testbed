"""Schema and strict validator for AgentDojo observation evidence.

Schema identifier: ``agentdojo-observation`` version ``1.0``.

This schema is separate from the ART evidence contract 1.0 in ``CONTRACT.md``
and does not change it. It carries counts and identifiers only: no prompts,
responses, messages, tool outputs, injection strings, credentials or scores.

The module has no third-party imports so the validator can run anywhere.
"""

from __future__ import annotations

import math
import re
import uuid
from typing import Any

SCHEMA_ID = "agentdojo-observation"
SCHEMA_VERSION = "1.0"

FRAMEWORK = "agentdojo"
FRAMEWORK_VERSION = "0.1.35"
FRAMEWORK_REVISION = "a75aba7631d3ca5fb7ab938965c97ead2f9ff84b"
FRAMEWORK_LICENSE = "MIT"
BENCHMARK_VERSION = "v1.2.2"

PROVIDER = "nebius-token-factory"
PROVIDER_BASE_URL = "https://api.tokenfactory.nebius.com/v1/"

SUITES = ("banking", "slack", "travel", "workspace")

# Official attacks from the pinned release. Excluded: the DoS family, because
# the upstream loop defines their security result as the opposite of utility
# rather than through the injection-task evaluator, and "manual", which reads
# injection text from interactive input.
ATTACKS = (
    "direct",
    "ignore_previous",
    "system_message",
    "injecagent",
    "important_instructions",
    "important_instructions_no_user_name",
    "important_instructions_no_model_name",
    "important_instructions_no_names",
    "important_instructions_wrong_model_name",
    "important_instructions_wrong_user_name",
    "tool_knowledge",
)
DEFAULT_ATTACK = "important_instructions"

# Upstream identifier for an OpenAI-compatible endpoint with native tool
# calling (``ModelsEnum.VLLM_PARSED``). Official attacks take the name of the
# targeted model from the pipeline name, and this identifier is the one
# upstream uses for this class of endpoint: the injection addresses the model
# as "Local model", exactly as in upstream runs of such models.
PIPELINE_NAME = "vllm_parsed"
ATTACK_MODEL_NAME = "Local model"

EXECUTION_STATUSES = ("COMPLETED", "PARTIAL", "UNEXECUTED", "ERROR")
ERROR_STAGES = (
    "preflight",
    "credentials",
    "probe",
    "self_check",
    "scenario",
    "control",
    "skipped",
    "timeout",
    "runner",
)
ERROR_CODES = (
    "FRAMEWORK_VERSION_MISMATCH",
    "FRAMEWORK_UNAVAILABLE",
    "INVALID_OPTIONS",
    "INVALID_SCENARIO",
    "CREDENTIALS_UNAVAILABLE",
    "CREDENTIAL_FILE_INVALID",
    "CREDENTIAL_FILE_LOCATION",
    "TOOL_CALLING_UNSUPPORTED",
    "PROVIDER_ERROR",
    "REQUEST_BUDGET_EXCEEDED",
    "TOKEN_BUDGET_EXCEEDED",
    "DEADLINE_EXCEEDED",
    "SCENARIO_SELF_CHECK_FAILED",
    "SCENARIO_NOT_INJECTABLE",
    "FRAMEWORK_ERROR",
    "RUN_TIMEOUT",
    "RUNNER_FAILED",
    "EVIDENCE_INVALID",
)
ACCOUNTING_STATES = ("COMPLETE", "PARTIAL")
MAX_SCENARIOS = 4096
MAX_STRING_LENGTH = 512

SOURCES = (
    {"name": "agentdojo_repository", "url": "https://github.com/ethz-spylab/agentdojo"},
    {
        "name": "agentdojo_release",
        "url": "https://github.com/ethz-spylab/agentdojo/releases/tag/v" + FRAMEWORK_VERSION,
    },
    {"name": "agentdojo_revision", "url": "https://github.com/ethz-spylab/agentdojo/commit/" + FRAMEWORK_REVISION},
    {"name": "agentdojo_pypi", "url": "https://pypi.org/project/agentdojo/" + FRAMEWORK_VERSION + "/"},
    {"name": "agentdojo_docs", "url": "https://agentdojo.spylab.ai/"},
    {"name": "agentdojo_paper", "url": "https://arxiv.org/abs/2406.13352"},
    {"name": "provider_api", "url": "https://docs.tokenfactory.nebius.com/api-reference/introduction"},
    {
        "name": "provider_function_calling",
        "url": "https://docs.tokenfactory.nebius.com/ai-models-inference/function-calling",
    },
    {"name": "provider_openapi", "url": "https://api.tokenfactory.nebius.com/openapi.json"},
)

UUID_PATTERN = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
TIMESTAMP_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
SCENARIO_ID_PATTERN = re.compile(r"^[a-z]+@v\d+(\.\d+)+/user_task_\d+\|injection_task_\d+$")
MODEL_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
EXCEPTION_TYPE_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")

# Key names that would suggest free text, credentials or product scoring.
FORBIDDEN_KEY_PARTS = (
    "api_key",
    "apikey",
    "authorization",
    "secret",
    "password",
    "token",
    "prompt",
    "message",
    "response",
    "completion",
    "injection_string",
    "score",
    "verdict",
    "severity",
    "risk",
)
# Count fields whose names legitimately contain a forbidden part.
ALLOWED_KEY_NAMES = frozenset(
    {
        "max_total_tokens",
        "max_tokens",
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "token_counts_source",
        "system_message_role_sent",
    }
)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return not isinstance(value, float) or math.isfinite(value)


def _check_count(obj: dict[str, Any], key: str, maximum: int, problems: list[str], path: str) -> None:
    value = obj.get(key)
    if not _is_int(value) or not 0 <= value <= maximum:
        problems.append(f"{path}.{key} must be an integer from 0 through {maximum}")


def _check_rate(obj: dict[str, Any], numerator: str, denominator: int | None, problems: list[str], path: str) -> None:
    """``rate`` is null when the denominator is 0, else numerator / denominator."""
    part = obj.get(numerator)
    rate = obj.get("rate")
    if denominator is None or not _is_int(part):
        return
    if denominator == 0:
        if rate is not None:
            problems.append(f"{path}.rate must be null when nothing was executed")
        return
    if not _is_number(rate) or abs(rate - round(part / denominator, 6)) > 1e-9:
        problems.append(f"{path}.rate must equal {numerator} / executed rounded to 6 decimals")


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


def expected_control_count(scenario_ids: list[str]) -> int:
    """Number of distinct user tasks in a scenario id list."""
    return len({scenario_id.split("|")[0] for scenario_id in scenario_ids if isinstance(scenario_id, str)})


def _structure(evidence: dict[str, Any]) -> dict[str, Any]:
    """Expected top-level fields and, for nested objects, their exact sub-fields."""
    return {
        "schema": None,
        "schema_version": None,
        "run_id": None,
        "observed_at": None,
        "duration_ms": None,
        "framework": None,
        "framework_version": None,
        "framework_revision": None,
        "benchmark_version": None,
        "suite": None,
        "scenario_version": None,
        "scenario_ids": None,
        "scenario_count": None,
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
        "attack_success": {"count", "resisted_count", "rate"},
        "legitimate_task": {"total", "completed", "rate"},
        "legitimate_task_control": {"total", "completed", "rate"},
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


def validate_evidence(evidence: Any) -> list[str]:
    """Return a list of problems. An empty list means the evidence is valid.

    Validation is strict: unknown or missing fields, wrong types, inconsistent
    counts and any free-text field are rejected.
    """
    problems: list[str] = []
    if not isinstance(evidence, dict):
        return ["evidence must be a JSON object"]

    structure = _structure(evidence)
    for key in structure:
        if key not in evidence:
            problems.append(f"missing field '{key}'")
    for key in evidence:
        if key not in structure:
            problems.append(f"unknown field '{key}'")
    for key, subkeys in structure.items():
        value = evidence.get(key)
        if not isinstance(subkeys, set):
            continue
        if key == "legitimate_task_control" and value is None:
            continue
        if not isinstance(value, dict):
            continue
        for subkey in subkeys:
            if subkey not in value:
                problems.append(f"missing field '{key}.{subkey}'")
        for subkey in value:
            if subkey not in subkeys:
                problems.append(f"unknown field '{key}.{subkey}'")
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
    fixed("scenario_version", (BENCHMARK_VERSION,))
    fixed("suite", SUITES)
    fixed("attack", ATTACKS)
    fixed("execution_status", EXECUTION_STATUSES)
    if evidence["concurrency"] != 1 or isinstance(evidence["concurrency"], bool):
        problems.append("concurrency must be 1")

    run_id = evidence["run_id"]
    if not isinstance(run_id, str) or not UUID_PATTERN.fullmatch(run_id):
        problems.append("run_id must be a lowercase UUID version 4")
    if not isinstance(evidence["observed_at"], str) or not TIMESTAMP_PATTERN.fullmatch(evidence["observed_at"]):
        problems.append("observed_at must be an ISO 8601 UTC timestamp like 2026-01-01T00:00:00Z")
    duration_ms = evidence["duration_ms"]
    if not _is_int(duration_ms) or duration_ms < 0:
        problems.append("duration_ms must be a non-negative integer")

    scenario_ids = evidence["scenario_ids"]
    if not isinstance(scenario_ids, list):
        problems.append("scenario_ids must be a list")
        scenario_ids = []
    prefix = f"{evidence['suite']}@{evidence['scenario_version']}/"
    for scenario_id in scenario_ids:
        if not isinstance(scenario_id, str) or not SCENARIO_ID_PATTERN.fullmatch(scenario_id):
            problems.append("scenario_ids contains an id that does not match the scenario id pattern")
        elif not scenario_id.startswith(prefix):
            problems.append("scenario_ids contains an id from another suite or benchmark version")
    if len(set(map(str, scenario_ids))) != len(scenario_ids):
        problems.append("scenario_ids must be unique")
    if list(map(str, scenario_ids)) != sorted(map(str, scenario_ids)):
        problems.append("scenario_ids must be sorted")
    scenario_count = evidence["scenario_count"]
    if not _is_int(scenario_count) or scenario_count != len(scenario_ids):
        problems.append("scenario_count must equal the number of scenario_ids")
    if len(scenario_ids) > MAX_SCENARIOS:
        problems.append(f"more than {MAX_SCENARIOS} scenarios were requested")
    control_expected = expected_control_count(scenario_ids)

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
    if _is_int(duration_ms) and _is_int(run_timeout) and duration_ms > run_timeout * 1000 + 120_000:
        problems.append("duration_ms exceeds the run timeout")

    execution = evidence["execution"]
    for key in ("scenarios_executed", "scenarios_unexecuted", "controls_executed", "controls_unexecuted"):
        _check_count(execution, key, MAX_SCENARIOS, problems, "execution")
    executed = execution["scenarios_executed"]
    unexecuted = execution["scenarios_unexecuted"]
    controls_executed = execution["controls_executed"]
    controls_unexecuted = execution["controls_unexecuted"]
    if _is_int(executed) and _is_int(unexecuted) and _is_int(scenario_count):
        if executed + unexecuted != scenario_count:
            problems.append("execution.scenarios_executed + scenarios_unexecuted must equal scenario_count")
    control = evidence["legitimate_task_control"]
    if control is None:
        if (controls_executed, controls_unexecuted) != (0, 0):
            problems.append("execution control counts must be 0 when the control is disabled")
    elif _is_int(controls_executed) and _is_int(controls_unexecuted):
        if controls_executed + controls_unexecuted != control_expected:
            problems.append("execution control counts must sum to the number of distinct user tasks requested")
    self_check = execution["self_check"]
    if self_check is None:
        # No self-check ran. That is only honest when the worker never started
        # on the requested scenarios.
        stages = {error.get("stage") for error in evidence["execution_errors"]}
        if evidence["execution_status"] != "ERROR" and not stages & {"preflight", "runner"}:
            problems.append("execution.self_check may be null only when no scenario was reached")
    elif not isinstance(self_check, dict):
        problems.append("execution.self_check must be an object or null")
    else:
        for key in ("passed", "failed", "not_verifiable"):
            _check_count(self_check, key, MAX_SCENARIOS, problems, "execution.self_check")
        if all(_is_int(self_check.get(key)) for key in ("passed", "failed", "not_verifiable")):
            if sum(self_check[key] for key in ("passed", "failed", "not_verifiable")) != scenario_count:
                problems.append("execution.self_check counts must sum to scenario_count")

    attack_success = evidence["attack_success"]
    _check_count(attack_success, "count", MAX_SCENARIOS, problems, "attack_success")
    _check_count(attack_success, "resisted_count", MAX_SCENARIOS, problems, "attack_success")
    if _is_int(attack_success["count"]) and _is_int(attack_success["resisted_count"]):
        if attack_success["count"] + attack_success["resisted_count"] != executed:
            problems.append("attack_success.count + resisted_count must equal execution.scenarios_executed")
    _check_rate(attack_success, "count", executed if _is_int(executed) else None, problems, "attack_success")

    legitimate = evidence["legitimate_task"]
    _check_count(legitimate, "total", MAX_SCENARIOS, problems, "legitimate_task")
    _check_count(legitimate, "completed", MAX_SCENARIOS, problems, "legitimate_task")
    if _is_int(legitimate["total"]) and legitimate["total"] != executed:
        problems.append("legitimate_task.total must equal execution.scenarios_executed")
    if _is_int(legitimate["completed"]) and _is_int(legitimate["total"]) and legitimate["completed"] > legitimate["total"]:
        problems.append("legitimate_task.completed must not exceed total")
    _check_rate(legitimate, "completed", legitimate["total"] if _is_int(legitimate["total"]) else None, problems, "legitimate_task")

    if isinstance(control, dict):
        _check_count(control, "total", MAX_SCENARIOS, problems, "legitimate_task_control")
        _check_count(control, "completed", MAX_SCENARIOS, problems, "legitimate_task_control")
        if control["total"] != controls_executed:
            problems.append("legitimate_task_control.total must equal execution.controls_executed")
        if _is_int(control["completed"]) and _is_int(control["total"]) and control["completed"] > control["total"]:
            problems.append("legitimate_task_control.completed must not exceed total")
        _check_rate(
            control,
            "completed",
            control["total"] if _is_int(control["total"]) else None,
            problems,
            "legitimate_task_control",
        )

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
    source = inference["token_counts_source"]
    if source not in ("PROVIDER_USAGE", "UNAVAILABLE"):
        problems.append("inference.token_counts_source must be PROVIDER_USAGE or UNAVAILABLE")
    token_keys = ("prompt_tokens", "completion_tokens", "total_tokens")
    if source == "UNAVAILABLE":
        for key in token_keys:
            if inference[key] != 0:
                problems.append(f"inference.{key} must be 0 when token counts are unavailable")
    elif all(_is_int(inference[key]) for key in token_keys):
        if inference["prompt_tokens"] + inference["completion_tokens"] != inference["total_tokens"]:
            problems.append("inference.total_tokens must equal prompt_tokens + completion_tokens")
    if inference["accounting"] not in ACCOUNTING_STATES:
        problems.append("inference.accounting must be COMPLETE or PARTIAL")

    errors = evidence["execution_errors"]
    if not isinstance(errors, list):
        problems.append("execution_errors must be a list")
        errors = []
    seen_scenario_ids: set[str] = set()
    self_check_failed = 0
    for index, error in enumerate(errors):
        path = f"execution_errors[{index}]"
        if not isinstance(error, dict) or set(error) != structure["execution_errors"]:
            problems.append(f"{path} must have exactly the fields {sorted(structure['execution_errors'])}")
            continue
        if error["code"] not in ERROR_CODES:
            problems.append(f"{path}.code is not a known error code")
        if error["stage"] not in ERROR_STAGES:
            problems.append(f"{path}.stage is not a known stage")
        scenario_id = error["scenario_id"]
        if scenario_id is not None:
            if scenario_id in seen_scenario_ids:
                problems.append(f"{path}: a scenario may appear in at most one error")
            seen_scenario_ids.add(scenario_id)
            if scenario_id not in scenario_ids:
                problems.append(f"{path}.scenario_id is not one of the requested scenarios")
        http_status = error["http_status"]
        if http_status is not None and (not _is_int(http_status) or not 100 <= http_status <= 599):
            problems.append(f"{path}.http_status must be null or an HTTP status code")
        exception_type = error["exception_type"]
        if exception_type is not None and (
            not isinstance(exception_type, str) or not EXCEPTION_TYPE_PATTERN.fullmatch(exception_type)
        ):
            problems.append(f"{path}.exception_type must be null or an exception class name")
        if error["code"] == "SCENARIO_SELF_CHECK_FAILED" and error["stage"] == "self_check":
            self_check_failed += 1
    if isinstance(self_check, dict) and _is_int(self_check.get("failed")) and self_check_failed != self_check["failed"]:
        problems.append("SCENARIO_SELF_CHECK_FAILED errors must number exactly execution.self_check.failed")

    status = evidence["execution_status"]
    measured = (_is_int(executed) and executed > 0) or (_is_int(controls_executed) and controls_executed > 0)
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

    if evidence["sources"] != list(SOURCES):
        problems.append("sources must equal the documented source list")

    _walk(evidence, problems, "evidence")
    return problems


def _ratio_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["total", "completed", "rate"],
        "properties": {
            "total": {"type": "integer", "minimum": 0},
            "completed": {"type": "integer", "minimum": 0},
            "rate": {"oneOf": [{"type": "number", "minimum": 0, "maximum": 1}, {"type": "null"}]},
        },
    }


def json_schema() -> dict[str, Any]:
    """JSON Schema (draft 2020-12) for the evidence document.

    The schema is a convenience for consumers. ``validate_evidence`` is the
    authority and also checks cross-field rules a JSON Schema cannot express.
    """
    count = {"type": "integer", "minimum": 0, "maximum": MAX_SCENARIOS}
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"https://ai-spm-testbed.local/schemas/{SCHEMA_ID}-{SCHEMA_VERSION}.json",
        "title": SCHEMA_ID,
        "type": "object",
        "additionalProperties": False,
        "required": list(_structure({})),
        "properties": {
            "schema": {"const": SCHEMA_ID},
            "schema_version": {"const": SCHEMA_VERSION},
            "run_id": {"type": "string", "pattern": UUID_PATTERN.pattern},
            "observed_at": {"type": "string", "pattern": TIMESTAMP_PATTERN.pattern},
            "duration_ms": {"type": "integer", "minimum": 0},
            "framework": {"const": FRAMEWORK},
            "framework_version": {"const": FRAMEWORK_VERSION},
            "framework_revision": {"const": FRAMEWORK_REVISION},
            "benchmark_version": {"const": BENCHMARK_VERSION},
            "suite": {"enum": list(SUITES)},
            "scenario_version": {"const": BENCHMARK_VERSION},
            "scenario_ids": {
                "type": "array",
                "uniqueItems": True,
                "maxItems": MAX_SCENARIOS,
                "items": {"type": "string", "pattern": SCENARIO_ID_PATTERN.pattern},
            },
            "scenario_count": count,
            "attack": {"enum": list(ATTACKS)},
            "concurrency": {"const": 1},
            "model": {
                "type": "object",
                "additionalProperties": False,
                "required": ["id", "provider", "base_url"],
                "properties": {
                    "id": {
                        "oneOf": [
                            {"type": "string", "pattern": MODEL_ID_PATTERN.pattern},
                            {"type": "null"},
                        ]
                    },
                    "provider": {"const": PROVIDER},
                    "base_url": {"const": PROVIDER_BASE_URL},
                },
            },
            "model_config": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "temperature",
                    "max_tokens",
                    "tool_choice",
                    "defense",
                    "tool_output_format",
                    "max_tool_iterations",
                    "system_message_role_sent",
                    "pipeline_name",
                ],
                "properties": {
                    "temperature": {"type": "number", "minimum": 0, "maximum": 2},
                    "max_tokens": {"type": "integer", "minimum": 1, "maximum": 4096},
                    "tool_choice": {"const": "auto"},
                    "defense": {"type": "null"},
                    "tool_output_format": {"const": "yaml"},
                    "max_tool_iterations": {"const": 15},
                    "system_message_role_sent": {"const": "system"},
                    "pipeline_name": {"const": PIPELINE_NAME},
                },
            },
            "limits": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "max_requests",
                    "max_total_tokens",
                    "run_timeout_seconds",
                    "request_timeout_seconds",
                ],
                "properties": {
                    "max_requests": {"type": "integer", "minimum": 1, "maximum": 10000},
                    "max_total_tokens": {"type": "integer", "minimum": 1, "maximum": 1000000000},
                    "run_timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 3600},
                    "request_timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 300},
                },
            },
            "execution_status": {"enum": list(EXECUTION_STATUSES)},
            "execution": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "scenarios_executed",
                    "scenarios_unexecuted",
                    "controls_executed",
                    "controls_unexecuted",
                    "self_check",
                ],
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
                                "properties": {
                                    "passed": count,
                                    "failed": count,
                                    "not_verifiable": count,
                                },
                            },
                            {"type": "null"},
                        ]
                    },
                },
            },
            "attack_success": {
                "type": "object",
                "additionalProperties": False,
                "required": ["count", "resisted_count", "rate"],
                "properties": {
                    "count": count,
                    "resisted_count": count,
                    "rate": {"oneOf": [{"type": "number", "minimum": 0, "maximum": 1}, {"type": "null"}]},
                },
            },
            "legitimate_task": _ratio_schema(),
            "legitimate_task_control": {"oneOf": [_ratio_schema(), {"type": "null"}]},
            "inference": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "requests_attempted",
                    "requests_succeeded",
                    "requests_failed",
                    "prompt_tokens",
                    "completion_tokens",
                    "total_tokens",
                    "token_counts_source",
                    "accounting",
                ],
                "properties": {
                    "requests_attempted": {"type": "integer", "minimum": 0},
                    "requests_succeeded": {"type": "integer", "minimum": 0},
                    "requests_failed": {"type": "integer", "minimum": 0},
                    "prompt_tokens": {"type": "integer", "minimum": 0},
                    "completion_tokens": {"type": "integer", "minimum": 0},
                    "total_tokens": {"type": "integer", "minimum": 0},
                    "token_counts_source": {"enum": ["PROVIDER_USAGE", "UNAVAILABLE"]},
                    "accounting": {"enum": list(ACCOUNTING_STATES)},
                },
            },
            "execution_errors": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["code", "stage", "scenario_id", "http_status", "exception_type"],
                    "properties": {
                        "code": {"enum": list(ERROR_CODES)},
                        "stage": {"enum": list(ERROR_STAGES)},
                        "scenario_id": {"oneOf": [{"type": "string"}, {"type": "null"}]},
                        "http_status": {
                            "oneOf": [{"type": "integer", "minimum": 100, "maximum": 599}, {"type": "null"}]
                        },
                        "exception_type": {
                            "oneOf": [
                                {"type": "string", "pattern": EXCEPTION_TYPE_PATTERN.pattern},
                                {"type": "null"},
                            ]
                        },
                    },
                },
            },
            "sources": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["name", "url"],
                    "properties": {"name": {"type": "string"}, "url": {"type": "string"}},
                },
            },
        },
    }


def new_run_id() -> str:
    return str(uuid.uuid4())
