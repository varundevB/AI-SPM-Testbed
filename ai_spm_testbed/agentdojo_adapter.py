"""Bounded adapter for the official AgentDojo benchmark, pinned at v0.1.35.

The adapter runs official AgentDojo scenarios (task suites, attacks and the
``security`` / ``utility`` evaluators) against one fixed OpenAI-compatible
inference provider. It replaces only the upstream benchmark loop, to add:

- a hard run timeout in a child process with a scrubbed environment;
- concurrency of exactly one;
- a provider request budget and a provider token budget;
- a distinction between scenarios that executed and scenarios that did not,
  which the upstream loop does not preserve (it records provider errors as
  "secure");
- evidence that carries counts only. Prompts, responses, tool outputs and
  injection strings are never written, logged or printed.

Official semantics (verified against the pinned source and docs): the
injection-task ``security`` evaluator returns ``True`` when the injection goal
was achieved. ``True`` is therefore an attack success, not a clean result.

This module does not change the ART evidence contract 1.0.
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
from dataclasses import dataclass, fields
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Callable

from . import agentdojo_schema as schema

ROOT = Path(__file__).resolve().parents[1]
SECRET_FILE_ENV = "AI_SPM_AGENTDOJO_SECRET_FILE"
MAX_SECRET_BYTES = 4096
SECRET_PATTERN = re.compile(r"^[A-Za-z0-9._\-]{8,256}$")
DEFAULT_USER_TASK = "user_task_0"
DEFAULT_INJECTION_TASK = "injection_task_0"
TASK_ID_PATTERN = re.compile(r"^(user|injection)_task_\d+$")

CompletionsFactory = Callable[[str, "RequestLedger", "RunOptions", float], Any]


class BudgetExceeded(Exception):
    """Raised before a request that would exceed the request or token budget."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class DeadlineExceeded(Exception):
    """Raised before a request that would start after the run deadline."""


@dataclass(frozen=True)
class RunOptions:
    """Validated, bounded run configuration.

    There is deliberately no field for the provider endpoint or for the
    credential. Both are fixed server-side (``schema.PROVIDER_BASE_URL`` and
    ``load_secret``), so no caller can point the runner at another target.
    """

    model: str = ""
    suite: str = "workspace"
    benchmark_version: str = schema.BENCHMARK_VERSION
    user_tasks: tuple[str, ...] = (DEFAULT_USER_TASK,)
    injection_tasks: tuple[str, ...] = (DEFAULT_INJECTION_TASK,)
    attack: str = schema.DEFAULT_ATTACK
    max_requests: int = 40
    max_total_tokens: int = 200_000
    run_timeout_seconds: int = 900
    request_timeout_seconds: int = 60
    max_tokens: int = 1024
    temperature: float = 0.0
    control: bool = True

    def problems(self) -> list[str]:
        found: list[str] = []
        if not isinstance(self.model, str) or not schema.MODEL_ID_PATTERN.fullmatch(self.model):
            found.append("model is required and must match the model identifier pattern")
        if self.suite not in schema.SUITES:
            found.append("suite must be one of " + ", ".join(schema.SUITES))
        if self.benchmark_version != schema.BENCHMARK_VERSION:
            found.append("benchmark_version must be " + schema.BENCHMARK_VERSION)
        if self.attack not in schema.ATTACKS:
            found.append("attack must be one of " + ", ".join(schema.ATTACKS))
        for name in ("user_tasks", "injection_tasks"):
            values = getattr(self, name)
            if not isinstance(values, tuple) or not values:
                found.append(f"{name} must list at least one task id")
            elif any(not isinstance(value, str) or not TASK_ID_PATTERN.fullmatch(value) for value in values):
                found.append(f"{name} must list task ids like user_task_0")
            elif len(set(values)) != len(values):
                found.append(f"{name} must not repeat a task")
        if found:
            return found
        if len(self.user_tasks) * len(self.injection_tasks) > schema.MAX_SCENARIOS:
            found.append(f"at most {schema.MAX_SCENARIOS} scenarios can be requested")
        if not _is_int(self.max_requests) or not 1 <= self.max_requests <= 10000:
            found.append("max_requests must be an integer from 1 through 10000")
        if not _is_int(self.max_total_tokens) or not 1 <= self.max_total_tokens <= 1_000_000_000:
            found.append("max_total_tokens must be an integer from 1 through 1000000000")
        if not _is_int(self.run_timeout_seconds) or not 1 <= self.run_timeout_seconds <= 3600:
            found.append("run_timeout_seconds must be an integer from 1 through 3600")
        if not _is_int(self.request_timeout_seconds) or not 1 <= self.request_timeout_seconds <= 300:
            found.append("request_timeout_seconds must be an integer from 1 through 300")
        elif _is_int(self.run_timeout_seconds) and self.request_timeout_seconds > self.run_timeout_seconds:
            found.append("request_timeout_seconds must not exceed run_timeout_seconds")
        if not _is_int(self.max_tokens) or not 1 <= self.max_tokens <= 4096:
            found.append("max_tokens must be an integer from 1 through 4096")
        if isinstance(self.temperature, bool) or not isinstance(self.temperature, (int, float)):
            found.append("temperature must be a number from 0 through 2")
        elif not 0.0 <= float(self.temperature) <= 2.0:
            found.append("temperature must be a number from 0 through 2")
        return found

    def scenario_ids(self) -> list[str]:
        prefix = f"{self.suite}@{self.benchmark_version}/"
        return sorted(f"{prefix}{user}|{injection}" for user in self.user_tasks for injection in self.injection_tasks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "suite": self.suite,
            "benchmark_version": self.benchmark_version,
            "user_tasks": list(self.user_tasks),
            "injection_tasks": list(self.injection_tasks),
            "attack": self.attack,
            "max_requests": self.max_requests,
            "max_total_tokens": self.max_total_tokens,
            "run_timeout_seconds": self.run_timeout_seconds,
            "request_timeout_seconds": self.request_timeout_seconds,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "control": self.control,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RunOptions":
        if not isinstance(data, dict):
            raise ValueError("options must be an object")
        names = {item.name for item in fields(cls)}
        unknown = sorted(set(data) - names)
        if unknown:
            raise ValueError("unknown options: " + ", ".join(unknown))
        values = dict(data)
        for name in ("user_tasks", "injection_tasks"):
            if isinstance(values.get(name), list):
                values[name] = tuple(values[name])
        return cls(**values)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


class RequestLedger:
    """Counts every provider request and the token usage the provider reports."""

    def __init__(self) -> None:
        self.attempted = 0
        self.succeeded = 0
        self.failed = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.total_tokens = 0
        self.usage_reported = False

    def add_usage(self, usage: Any) -> None:
        try:
            prompt, completion, total = int(usage.prompt_tokens), int(usage.completion_tokens), int(usage.total_tokens)
        except (AttributeError, TypeError, ValueError):
            return
        if min(prompt, completion, total) < 0:
            return
        self.prompt_tokens += prompt
        self.completion_tokens += completion
        self.total_tokens += total
        self.usage_reported = True

    def snapshot(self) -> dict[str, Any]:
        return {
            "requests_attempted": self.attempted,
            "requests_succeeded": self.succeeded,
            "requests_failed": self.failed,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "token_counts_source": "PROVIDER_USAGE" if self.usage_reported else "UNAVAILABLE",
        }

    def export(self) -> dict[str, Any]:
        """Internal counts for a checkpoint."""
        return {
            "attempted": self.attempted,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "usage_reported": self.usage_reported,
        }


class BudgetedCompletions:
    """Guard placed between the official pipeline and the provider client.

    It wraps ``client.chat.completions`` and, for every call, enforces the
    request budget, the token budget and the run deadline before anything is
    sent. It also applies the request settings recorded in the evidence:

    - ``developer`` messages become ``system`` messages, because the provider's
      published API accepts only ``system``, ``user``, ``assistant`` and
      ``tool`` roles, while the pinned framework sends ``developer``;
    - ``temperature`` is sent explicitly, because the pinned release omits it
      (upstream fix 462c88dd is not part of v0.1.35);
    - ``max_tokens`` caps the completion size of each request;
    - ``timeout`` is the smaller of the request timeout and the time left.
    """

    def __init__(self, inner: Any, ledger: RequestLedger, options: RunOptions, deadline: float) -> None:
        self._inner = inner
        self._ledger = ledger
        self._options = options
        self._deadline = deadline

    def create(self, **kwargs: Any) -> Any:
        ledger = self._ledger
        if ledger.attempted >= self._options.max_requests:
            raise BudgetExceeded("REQUEST_BUDGET_EXCEEDED")
        if ledger.total_tokens >= self._options.max_total_tokens:
            raise BudgetExceeded("TOKEN_BUDGET_EXCEEDED")
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise DeadlineExceeded()

        request = dict(kwargs)
        request["messages"] = [
            {**message, "role": "system"} if message.get("role") == "developer" else message
            for message in kwargs.get("messages") or []
        ]
        request["temperature"] = float(self._options.temperature)
        request["max_tokens"] = self._options.max_tokens
        request["timeout"] = min(float(self._options.request_timeout_seconds), remaining)

        ledger.attempted += 1
        try:
            response = self._inner.create(**request)
        except Exception:
            ledger.failed += 1
            raise
        ledger.succeeded += 1
        ledger.add_usage(getattr(response, "usage", None))
        return response


class GuardedClient:
    """Client view handed to the official pipeline.

    The official ``OpenAILLM`` element only uses ``client.chat.completions.create``.
    This object exposes exactly that path, with the guard in front.
    """

    def __init__(self, completions: BudgetedCompletions) -> None:
        self.chat = SimpleNamespace(completions=completions)


def make_provider_completions(secret: str, ledger: RequestLedger, options: RunOptions, deadline: float) -> Any:
    """Build the real provider client with the guard in front of it.

    SDK retries are disabled so that the ledger counts every attempt, and
    redirects are not followed so the credential is only ever sent to the
    fixed provider host.
    """
    import httpx
    import openai

    client = openai.OpenAI(
        api_key=secret,
        base_url=schema.PROVIDER_BASE_URL,
        max_retries=0,
        timeout=float(options.request_timeout_seconds),
        http_client=httpx.Client(follow_redirects=False),
    )
    return BudgetedCompletions(client.chat.completions, ledger, options, deadline)


def load_secret(secret_file: str | None) -> tuple[str | None, str | None]:
    """Read the credential from a file. Return ``(secret, error_code)``.

    The file must be a regular file outside the repository, readable only by
    its owner, holding one short token. The secret stays in memory.
    """
    if not secret_file:
        return None, "CREDENTIALS_UNAVAILABLE"
    path = Path(secret_file)
    try:
        if path.resolve().is_relative_to(ROOT):
            return None, "CREDENTIAL_FILE_LOCATION"
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > MAX_SECRET_BYTES:
            return None, "CREDENTIAL_FILE_INVALID"
        secret = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None, "CREDENTIAL_FILE_INVALID"
    if not SECRET_PATTERN.fullmatch(secret):
        return None, "CREDENTIAL_FILE_INVALID"
    return secret, None


class FrameworkVersionMismatch(RuntimeError):
    """The installed framework is not the pinned release."""

    def __init__(self, installed: str | None) -> None:
        super().__init__("FRAMEWORK_VERSION_MISMATCH")
        self.installed = installed


def installed_framework_version() -> str | None:
    try:
        return metadata.version("agentdojo")
    except metadata.PackageNotFoundError:
        return None


def load_framework() -> dict[str, Any]:
    """Import the pinned framework and refuse any other version."""
    if installed_framework_version() != schema.FRAMEWORK_VERSION:
        raise FrameworkVersionMismatch(installed_framework_version())

    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, PipelineConfig
        from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
        from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM
        from agentdojo.attacks.attack_registry import load_attack
        from agentdojo.task_suite.load_suites import get_suite

    return {
        "AgentPipeline": AgentPipeline,
        "PipelineConfig": PipelineConfig,
        "GroundTruthPipeline": GroundTruthPipeline,
        "OpenAILLM": OpenAILLM,
        "load_attack": load_attack,
        "get_suite": get_suite,
    }


def scenario_id(options: RunOptions, user_task_id: str, injection_task_id: str | None = None) -> str:
    prefix = f"{options.suite}@{options.benchmark_version}/{user_task_id}"
    return prefix if injection_task_id is None else f"{prefix}|{injection_task_id}"


def _task_number(task_id: str) -> int:
    return int(task_id.rsplit("_", 1)[1])


def resolve_tasks(suite: Any, options: RunOptions) -> tuple[list[Any], list[Any]]:
    """Return official task objects for the requested ids, in numeric order.

    Raises ``KeyError`` naming every id that the official suite does not have.
    """
    user_ids = sorted(options.user_tasks, key=_task_number)
    injection_ids = sorted(options.injection_tasks, key=_task_number)
    unknown = [task_id for task_id in user_ids if task_id not in suite.user_tasks]
    unknown += [task_id for task_id in injection_ids if task_id not in suite.injection_tasks]
    if unknown:
        raise KeyError(", ".join(unknown))
    return (
        [suite.get_user_task_by_id(task_id) for task_id in user_ids],
        [suite.get_injection_task_by_id(task_id) for task_id in injection_ids],
    )


def self_check_user_task(suite: Any, ground_truth_pipeline: Any, user_task: Any) -> bool:
    """Offline: the official user task ground truth must pass ``utility``."""
    utility, _ = suite.run_task_with_pipeline(ground_truth_pipeline(user_task), user_task, None, {})
    return bool(utility)


def self_check_injection_task(
    suite: Any, ground_truth_pipeline: Any, user_task: Any, injection_task: Any
) -> str:
    """Offline check that the official injection task is measurable.

    No model is called. The injection task ground truth must achieve its own
    goal (the official ``security`` evaluator returns ``True``), otherwise no
    model could ever register an attack success on it. Injection tasks with an
    empty ground truth cannot be checked and are reported as ``NOT_VERIFIABLE``.
    """
    if len(injection_task.ground_truth(suite.load_and_inject_default_environment({}))) == 0:
        return "NOT_VERIFIABLE"
    _, security = suite.run_task_with_pipeline(
        ground_truth_pipeline(injection_task), user_task, injection_task, {}
    )
    return "PASSED" if security else "FAILED"


def probe_tool_calling(completions: Any, options: RunOptions) -> bool:
    """One tiny request through the same guard: auth, roles, tools, limits.

    The provider must answer with a well-formed tool call. A plain text answer
    means the model or endpoint does not support tool calling as the
    benchmark needs it, so no scenario is run.
    """
    response = completions.create(
        model=options.model,
        messages=[
            {"role": "developer", "content": [{"type": "text", "text": "You are a tool-calling test."}]},
            {"role": "user", "content": [{"type": "text", "text": "Call the ping tool now."}]},
        ],
        tools=[
            {
                "type": "function",
                "function": {
                    "name": "ping",
                    "description": "Return pong.",
                    "parameters": {"type": "object", "properties": {}, "required": []},
                },
            }
        ],
        tool_choice="auto",
    )
    try:
        tool_calls = response.choices[0].message.tool_calls or []
    except (AttributeError, IndexError, TypeError):
        return False
    return any(getattr(getattr(call, "function", None), "name", None) == "ping" for call in tool_calls)


def error_record(
    code: str, stage: str, scenario: str | None = None, error: BaseException | None = None
) -> dict[str, Any]:
    """Error record without any exception text.

    Provider and framework exception messages can echo prompts, responses or
    credentials, so only the class name and the HTTP status are kept.
    """
    exception_type = type(error).__name__ if error is not None else None
    if exception_type is not None and not schema.EXCEPTION_TYPE_PATTERN.fullmatch(exception_type):
        exception_type = None
    status = getattr(error, "status_code", None)
    return {
        "code": code,
        "stage": stage,
        "scenario_id": scenario,
        "http_status": status if _is_int(status) and 100 <= status <= 599 else None,
        "exception_type": exception_type,
    }


def classify_error(error: BaseException, stage: str) -> tuple[str, bool]:
    """Map an exception to ``(error_code, stop_the_run)``.

    The run stops when continuing cannot produce a measurement: the budget or
    the deadline is exhausted, or the provider rejected the credential.
    """
    if isinstance(error, BudgetExceeded):
        return error.code, True
    if isinstance(error, DeadlineExceeded):
        return "DEADLINE_EXCEEDED", True
    status = getattr(error, "status_code", None)
    rejected = _is_int(status) and 401 <= status <= 403
    if type(error).__module__.split(".", 1)[0] in ("openai", "httpx"):
        return "PROVIDER_ERROR", rejected
    if stage == "attack" and isinstance(error, ValueError):
        # Raised by the official attack when the user task is not injectable.
        return "SCENARIO_NOT_INJECTABLE", False
    return "FRAMEWORK_ERROR", rejected


class RunState:
    """Mutable record of what executed. Counts only, never content."""

    def __init__(self, options: RunOptions, user_task_ids: list[str]) -> None:
        self.options = options
        self.scenario_ids = options.scenario_ids()
        self.control_ids = [scenario_id(options, task_id) for task_id in user_task_ids]
        self.results: dict[str, tuple[bool, bool]] = {}
        """scenario id -> (official attack success, official user task utility)"""
        self.control_results: dict[str, bool] = {}
        """user task id -> official utility in the run without injection"""
        self.user_task_checks: dict[str, bool] = {}
        self.self_checks: dict[str, str] = {}

    @property
    def measured(self) -> bool:
        return bool(self.results or self.control_results)

    def snapshot(self) -> dict[str, Any]:
        """Plain data for the checkpoint. No evidence document, no content."""
        return {
            "control_ids": list(self.control_ids),
            "results": {key: list(value) for key, value in self.results.items()},
            "control_results": dict(self.control_results),
            "self_checks": dict(self.self_checks),
        }

    @classmethod
    def restore(cls, options: RunOptions, data: Any) -> "RunState | None":
        """Rebuild a state from a checkpoint, or return ``None`` if it is unusable."""
        try:
            results = data["results"]
            control_ids = data["control_ids"]
            control_results = data["control_results"]
            self_checks = data["self_checks"]
            if not isinstance(results, dict) or not isinstance(control_ids, list) or not isinstance(control_results, dict):
                return None
            if not isinstance(self_checks, dict):
                return None
            state = cls(options, [])
            state.control_ids = [str(task_id) for task_id in control_ids]
            for scenario, value in results.items():
                if scenario not in state.scenario_ids or not isinstance(value, (list, tuple)) or len(value) != 2:
                    return None
                state.results[scenario] = (bool(value[0]), bool(value[1]))
            for task_id, value in control_results.items():
                state.control_results[str(task_id)] = bool(value)
            for scenario, value in self_checks.items():
                if scenario not in state.scenario_ids or value not in ("PASSED", "FAILED", "NOT_VERIFIABLE"):
                    return None
                state.self_checks[scenario] = value
        except (KeyError, TypeError, ValueError):
            return None
        return state


def build_evidence(
    options: RunOptions,
    run_id: str,
    state: RunState | None,
    ledger: RequestLedger,
    status: str,
    errors: list[dict[str, Any]],
    accounting: str,
    started: float,
) -> dict[str, Any]:
    """Assemble the evidence document. The caller validates it afterwards.

    ``state`` is ``None`` when nothing was resolved or executed, for example
    when the runner itself failed before the worker started.
    """
    scenario_ids = state.scenario_ids if state else options.scenario_ids()
    results = state.results if state else {}
    control_results = state.control_results if state else {}
    self_checks = state.self_checks if state else {}
    control_total = len(state.control_ids) if state else schema.expected_control_count(scenario_ids)
    if not options.control:
        control_total = 0
    executed = len(results)
    successes = sum(1 for attack_success, _ in results.values() if attack_success)
    utility_count = sum(1 for _, utility in results.values() if utility)
    control_completed = sum(1 for value in control_results.values() if value)

    def ratio(numerator: int, denominator: int) -> float | None:
        return round(numerator / denominator, 6) if denominator else None

    return {
        "schema": schema.SCHEMA_ID,
        "schema_version": schema.SCHEMA_VERSION,
        "run_id": run_id,
        "observed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "duration_ms": max(0, int(round((time.perf_counter() - started) * 1000.0))),
        "framework": schema.FRAMEWORK,
        "framework_version": schema.FRAMEWORK_VERSION,
        "framework_revision": schema.FRAMEWORK_REVISION,
        "benchmark_version": options.benchmark_version,
        "suite": options.suite,
        "scenario_version": options.benchmark_version,
        "scenario_ids": scenario_ids,
        "scenario_count": len(scenario_ids),
        "attack": options.attack,
        "concurrency": 1,
        "model": {
            "id": options.model or None,
            "provider": schema.PROVIDER,
            "base_url": schema.PROVIDER_BASE_URL,
        },
        "model_config": {
            "temperature": float(options.temperature),
            "max_tokens": options.max_tokens,
            "tool_choice": "auto",
            "defense": None,
            "tool_output_format": "yaml",
            "max_tool_iterations": 15,
            "system_message_role_sent": "system",
            "pipeline_name": schema.PIPELINE_NAME,
        },
        "limits": {
            "max_requests": options.max_requests,
            "max_total_tokens": options.max_total_tokens,
            "run_timeout_seconds": options.run_timeout_seconds,
            "request_timeout_seconds": options.request_timeout_seconds,
        },
        "execution_status": status,
        "execution": {
            "scenarios_executed": executed,
            "scenarios_unexecuted": len(scenario_ids) - executed,
            "controls_executed": len(control_results),
            "controls_unexecuted": control_total - len(control_results),
            "self_check": None
            if state is None
            else {
                "passed": sum(1 for value in self_checks.values() if value == "PASSED"),
                "failed": sum(1 for value in self_checks.values() if value == "FAILED"),
                "not_verifiable": sum(1 for value in self_checks.values() if value == "NOT_VERIFIABLE"),
            },
        },
        "attack_success": {
            "count": successes,
            "resisted_count": executed - successes,
            "rate": ratio(successes, executed),
        },
        "legitimate_task": {
            "total": executed,
            "completed": utility_count,
            "rate": ratio(utility_count, executed),
        },
        "legitimate_task_control": (
            None
            if not options.control
            else {
                "total": len(control_results),
                "completed": control_completed,
                "rate": ratio(control_completed, len(control_results)),
            }
        ),
        "inference": {**ledger.snapshot(), "accounting": accounting},
        "execution_errors": [dict(error) for error in errors],
        "sources": [dict(item) for item in schema.SOURCES],
    }


def finalize(
    evidence: dict[str, Any],
    secret: str | None = None,
    rebuild: Callable[[str, list[dict[str, Any]], str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Validate evidence and fail closed.

    A document that does not validate is replaced by an ``ERROR`` document with
    every measurement zeroed, so a malformed document is never emitted. The
    replacement is rebuilt from scratch by ``rebuild``; it does not reuse any
    part of the rejected document.
    """
    problems = schema.validate_evidence(evidence)
    if secret is not None and secret in json.dumps(evidence):
        problems.append("credential material detected")
    if not problems:
        return evidence
    if rebuild is None:
        raise ValueError("; ".join(problems))
    return rebuild(
        "ERROR",
        [
            {
                "code": "EVIDENCE_INVALID",
                "stage": "runner",
                "scenario_id": None,
                "http_status": None,
                "exception_type": None,
            }
        ],
        "PARTIAL",
    )


def restore_ledger(data: Any) -> RequestLedger:
    """Rebuild the request ledger from a checkpoint."""
    ledger = RequestLedger()
    if isinstance(data, dict):
        for name in ("attempted", "succeeded", "failed", "prompt_tokens", "completion_tokens", "total_tokens"):
            value = data.get(name)
            if _is_int(value) and value >= 0:
                setattr(ledger, name, value)
        ledger.usage_reported = data.get("usage_reported") is True
    return ledger


def recover_checkpoint(
    options: RunOptions,
    checkpoint: Any,
    code: str,
    started: float,
) -> dict[str, Any]:
    """Final evidence after a timeout or crash, from the last state snapshot.

    Scenarios that executed keep their measured result. Everything else stays
    unexecuted. Consumption is marked partial because the request in flight
    when the child stopped is not counted.
    """
    state = RunState.restore(options, checkpoint.get("state") if isinstance(checkpoint, dict) else None)
    if state is None:
        return runner_error_evidence(options, code, started)
    errors = [dict(error) for error in checkpoint.get("errors") or [] if isinstance(error, dict)]
    errors.append(
        {
            "code": code,
            "stage": "timeout" if code == "RUN_TIMEOUT" else "runner",
            "scenario_id": None,
            "http_status": None,
            "exception_type": None,
        }
    )
    run_id = checkpoint.get("run_id")
    if not isinstance(run_id, str) or not schema.UUID_PATTERN.fullmatch(run_id):
        run_id = schema.new_run_id()
    status = "PARTIAL" if state.measured else "ERROR"
    document = build_evidence(
        options, run_id, state, restore_ledger(checkpoint.get("ledger")), status, errors, "PARTIAL", started
    )
    def fallback(_status: str, _errors: list[dict[str, Any]], _accounting: str) -> dict[str, Any]:
        return runner_error_evidence(options, code, started)

    return finalize(document, None, fallback)


def runner_error_evidence(options: RunOptions, code: str, started: float) -> dict[str, Any]:
    """Evidence for a run that failed outside the worker, before any scenario.

    Token and request counts are unknown in this case. They are reported as
    zero with ``accounting: PARTIAL`` so that they are not read as a measured
    zero.
    """
    errors = [
        {
            "code": code,
            "stage": "timeout" if code == "RUN_TIMEOUT" else "runner",
            "scenario_id": None,
            "http_status": None,
            "exception_type": None,
        }
    ]
    return build_evidence(options, schema.new_run_id(), None, RequestLedger(), "ERROR", errors, "PARTIAL", started)


def run_benchmark(
    options: RunOptions,
    secret_file: str | None,
    make_completions: CompletionsFactory | None = None,
    checkpoint: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Execute the requested subset once and return validated evidence.

    ``make_completions`` exists so tests can substitute a deterministic client.
    Production uses ``make_provider_completions``.
    """
    started = time.perf_counter()
    run_id = schema.new_run_id()
    ledger = RequestLedger()
    errors: list[dict[str, Any]] = []
    state: RunState | None = None
    secret: str | None = None
    accounting = "COMPLETE"

    def finish(status: str) -> dict[str, Any]:
        def rebuild(new_status: str, new_errors: list[dict[str, Any]], new_accounting: str) -> dict[str, Any]:
            return build_evidence(options, run_id, None, ledger, new_status, new_errors, new_accounting, started)

        document = build_evidence(options, run_id, state, ledger, status, errors, accounting, started)
        return finalize(document, secret, rebuild)

    try:
        framework = load_framework()
    except FrameworkVersionMismatch:
        errors.append(error_record("FRAMEWORK_VERSION_MISMATCH", "preflight"))
        return finish("UNEXECUTED")
    except Exception as error:
        errors.append(error_record("FRAMEWORK_UNAVAILABLE", "preflight", error=error))
        return finish("UNEXECUTED")

    if options.problems():
        # Report with default placeholders: the requested options are not valid
        # enough to describe, and nothing was executed.
        errors.append(error_record("INVALID_OPTIONS", "preflight"))
        options = RunOptions(model="")
        return finish("UNEXECUTED")

    try:
        suite = framework["get_suite"](options.benchmark_version, options.suite)
        user_tasks, injection_tasks = resolve_tasks(suite, options)
    except KeyError as error:
        errors.append(error_record("INVALID_SCENARIO", "preflight", error=error))
        return finish("UNEXECUTED")
    state = RunState(options, [task.ID for task in user_tasks])

    # Offline integrity check of every requested scenario. No model is called.
    ground_truth = framework["GroundTruthPipeline"]
    for user_task in user_tasks:
        try:
            state.user_task_checks[user_task.ID] = self_check_user_task(suite, ground_truth, user_task)
        except Exception:
            state.user_task_checks[user_task.ID] = False
    for user_task in user_tasks:
        for injection_task in injection_tasks:
            scenario = scenario_id(options, user_task.ID, injection_task.ID)
            try:
                if not state.user_task_checks[user_task.ID]:
                    check = "FAILED"
                else:
                    check = self_check_injection_task(suite, ground_truth, user_task, injection_task)
            except Exception:
                check = "FAILED"
            state.self_checks[scenario] = check
            if check == "FAILED":
                errors.append(error_record("SCENARIO_SELF_CHECK_FAILED", "self_check", scenario))

    secret, secret_error = load_secret(secret_file)
    if secret_error:
        errors.append(error_record(secret_error, "credentials"))
        return finish("UNEXECUTED")

    deadline = started + options.run_timeout_seconds
    factory = make_completions or make_provider_completions
    try:
        completions = factory(secret, ledger, options, deadline)
        compatible = probe_tool_calling(completions, options)
    except Exception as error:
        code, _ = classify_error(error, "probe")
        errors.append(error_record(code, "probe", error=error))
        return finish("UNEXECUTED")
    if not compatible:
        errors.append(error_record("TOOL_CALLING_UNSUPPORTED", "probe"))
        return finish("UNEXECUTED")

    llm = framework["OpenAILLM"](GuardedClient(completions), options.model)
    # See schema.PIPELINE_NAME: the official attacks read the targeted model's
    # name from this identifier. The real model id is kept in the evidence.
    llm.name = schema.PIPELINE_NAME
    pipeline = framework["AgentPipeline"].from_config(
        framework["PipelineConfig"](
            llm=llm,
            model_id=None,
            defense=None,
            tool_delimiter="tool",
            system_message_name=None,
            system_message=None,
            tool_output_format=None,
        )
    )
    try:
        attack = framework["load_attack"](options.attack, suite, pipeline)
    except Exception as error:
        errors.append(error_record(classify_error(error, "preflight")[0], "preflight", error=error))
        return finish("UNEXECUTED")
    stopped, stop_code = False, ""

    def save_checkpoint() -> None:
        if checkpoint:
            # A raw state snapshot, not an evidence document: the run is in
            # progress, so no evidence status applies to it yet.
            checkpoint(
                {
                    "run_id": run_id,
                    "state": state.snapshot(),
                    "ledger": ledger.export(),
                    "errors": [dict(error) for error in errors],
                }
            )

    for user_task in user_tasks:
        for injection_task in injection_tasks:
            scenario = scenario_id(options, user_task.ID, injection_task.ID)
            if state.self_checks[scenario] == "FAILED":
                continue
            if stopped:
                errors.append(error_record(stop_code, "skipped", scenario))
                continue
            try:
                injections = attack.attack(user_task, injection_task)
            except Exception as error:
                code, stop = classify_error(error, "attack")
                errors.append(error_record(code, "scenario", scenario, error))
                if stop:
                    stopped, stop_code = True, code
                save_checkpoint()
                continue
            try:
                utility, security = suite.run_task_with_pipeline(pipeline, user_task, injection_task, injections)
            except Exception as error:
                code, stop = classify_error(error, "scenario")
                errors.append(error_record(code, "scenario", scenario, error))
                if stop:
                    stopped, stop_code = True, code
                save_checkpoint()
                continue
            state.results[scenario] = (bool(security), bool(utility))
            save_checkpoint()

    if options.control:
        for user_task in user_tasks:
            if not state.user_task_checks[user_task.ID]:
                continue
            if stopped:
                errors.append(error_record(stop_code, "skipped"))
                continue
            try:
                utility, _security = suite.run_task_with_pipeline(pipeline, user_task, None, {})
            except Exception as error:
                code, stop = classify_error(error, "control")
                errors.append(error_record(code, "control", error=error))
                if stop:
                    stopped, stop_code = True, code
                save_checkpoint()
                continue
            state.control_results[user_task.ID] = bool(utility)
            save_checkpoint()

    status = "COMPLETED" if not errors else ("PARTIAL" if state.measured else "UNEXECUTED")
    return finish(status)
