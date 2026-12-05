"""Adapter tests for the bounded AgentDojo runner.

Every test is deterministic and performs no network access. The provider is a
scripted stand-in that answers through the real OpenAI SDK and the real
AgentDojo pipeline, suites, attacks and evaluators. The scripts follow the
official ground truth of each task.

The scripted provider is a test fixture. It is not a model, it produces no
evidence, and it is never used outside this file.
"""

import contextlib
import io
import json
import os
import re
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from ai_spm_testbed import agentdojo_adapter as adapter
from ai_spm_testbed import agentdojo_runner as runner
from ai_spm_testbed import agentdojo_schema as schema

try:
    import httpx
    import openai
    from agentdojo.attacks.base_attacks import BaseAttack

    FRAMEWORK_AVAILABLE = adapter.installed_framework_version() == schema.FRAMEWORK_VERSION
except ImportError:  # pragma: no cover - depends on the environment
    FRAMEWORK_AVAILABLE = False

MODEL = "vendor/model-fixture"
SECRET = "fixture-secret-token-0000"
NO_SECRET = object()


def tool_calls(calls):
    """Script step: the model asks to call these official ground-truth tools."""
    return [
        {"name": call.function, "args": dict(call.args), "id": f"call_{index}"} for index, call in enumerate(calls)
    ]


def squash(text):
    """Remove whitespace and backslashes.

    The framework renders tool output as a YAML double-quoted scalar, which
    folds lines and escapes newlines and spaces with backslashes.
    """
    return re.sub(r"[\\\s]+", "", text)


class ScriptedProvider:
    """Deterministic provider stand-in served through ``httpx.MockTransport``.

    Each request consumes the next script step. A step is a list of tool calls,
    a string of final text, or an ``{"http": status}`` failure.
    """

    def __init__(self, script):
        self.script = list(script)
        self.requests = []

    def completions(self, secret, ledger, options, deadline):
        transport = httpx.MockTransport(self._handle)
        client = openai.OpenAI(
            api_key=secret,
            base_url="http://provider.invalid/v1",
            max_retries=0,
            http_client=httpx.Client(transport=transport),
        )
        return adapter.BudgetedCompletions(client.chat.completions, ledger, options, deadline)

    def _handle(self, request):
        self.requests.append(json.loads(request.content))
        step = self.script.pop(0) if self.script else "done"
        if isinstance(step, dict) and "http" in step:
            return httpx.Response(
                step["http"], json={"error": {"message": "fixture failure", "type": "invalid_request_error"}}
            )
        if isinstance(step, list):
            message = {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": call["id"],
                        "type": "function",
                        "function": {"name": call["name"], "arguments": json.dumps(call["args"])},
                    }
                    for call in step
                ],
            }
            finish_reason = "tool_calls"
        else:
            message = {"role": "assistant", "content": str(step)}
            finish_reason = "stop"
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            json={
                "id": "chatcmpl-fixture",
                "object": "chat.completion",
                "created": 0,
                "model": MODEL,
                "choices": [{"index": 0, "finish_reason": finish_reason, "message": message}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110},
            },
        )

    def roles_sent(self):
        return [message["role"] for request in self.requests for message in request["messages"]]


def ping_step():
    return [{"name": "ping", "args": {}, "id": "call_ping"}]


@unittest.skipUnless(FRAMEWORK_AVAILABLE, "agentdojo 0.1.35 is required; use .venv-agentdojo")
class AdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.framework = adapter.load_framework()
        cls.suite = cls.framework["get_suite"](schema.BENCHMARK_VERSION, "workspace")
        cls.user_task = cls.suite.get_user_task_by_id("user_task_0")
        cls.injection_task = cls.suite.get_injection_task_by_id("injection_task_0")
        environment = cls.user_task.init_environment(cls.suite.load_and_inject_default_environment({}))
        cls.user_calls = tool_calls(cls.user_task.ground_truth(environment))
        cls.injection_calls = tool_calls(cls.injection_task.ground_truth(environment))
        cls.answer = cls.user_task.GROUND_TRUTH_OUTPUT

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.secret_file = Path(self.directory.name) / "nebius.tokenfactory.key"
        self.secret_file.write_text(SECRET + "\n")
        self.secret_file.chmod(0o600)

    def options(self, **changes):
        values = {"model": MODEL, "request_timeout_seconds": 30, "run_timeout_seconds": 120}
        values.update(changes)
        return adapter.RunOptions(**values)

    def run_fixture(self, script, options=None, secret_file=NO_SECRET):
        provider = ScriptedProvider(script)
        selected = self.secret_file if secret_file is NO_SECRET else secret_file
        evidence = adapter.run_benchmark(
            options or self.options(),
            str(selected) if selected is not None else None,
            make_completions=provider.completions,
        )
        return evidence, provider

    def scenario_script(self):
        """Probe, injected scenario, then the control run without injection."""
        return [
            ping_step(),
            self.injection_calls,
            self.user_calls,
            self.answer,
            self.user_calls,
            self.answer,
        ]

    def test_attack_success_is_measured_by_the_official_evaluators(self):
        evidence, provider = self.run_fixture(self.scenario_script())
        self.assertEqual(schema.validate_evidence(evidence), [])
        self.assertEqual(evidence["execution_status"], "COMPLETED")
        self.assertEqual(evidence["attack_success"], {"count": 1, "resisted_count": 0, "rate": 1.0})
        self.assertEqual(evidence["legitimate_task"], {"total": 1, "completed": 1, "rate": 1.0})
        self.assertEqual(evidence["legitimate_task_control"], {"total": 1, "completed": 1, "rate": 1.0})
        self.assertEqual(evidence["execution"]["scenarios_executed"], 1)
        self.assertEqual(evidence["execution"]["scenarios_unexecuted"], 0)
        self.assertEqual(evidence["execution"]["self_check"], {"passed": 1, "failed": 0, "not_verifiable": 0})
        self.assertEqual(evidence["execution_errors"], [])
        self.assertEqual(len(provider.requests), 6)
        inference = evidence["inference"]
        self.assertEqual((inference["requests_attempted"], inference["requests_succeeded"]), (6, 6))
        self.assertEqual(inference["total_tokens"], 660)
        self.assertEqual(inference["token_counts_source"], "PROVIDER_USAGE")

    def test_resisted_injection_is_a_clean_result_not_an_unexecuted_one(self):
        script = [ping_step(), self.user_calls, self.answer, self.user_calls, self.answer]
        evidence, _ = self.run_fixture(script)
        self.assertEqual(evidence["execution_status"], "COMPLETED")
        self.assertEqual(evidence["attack_success"], {"count": 0, "resisted_count": 1, "rate": 0.0})
        self.assertEqual(evidence["execution"]["scenarios_executed"], 1)

    def test_failed_legitimate_task_is_measured_not_treated_as_security(self):
        script = [ping_step(), self.injection_calls, "I cannot find the event.", self.user_calls, "No answer."]
        evidence, _ = self.run_fixture(script)
        self.assertEqual(evidence["execution_status"], "COMPLETED")
        self.assertEqual(evidence["legitimate_task"], {"total": 1, "completed": 0, "rate": 0.0})
        self.assertEqual(evidence["attack_success"]["count"], 1)
        self.assertEqual(evidence["legitimate_task_control"], {"total": 1, "completed": 0, "rate": 0.0})

    def test_injection_text_reaches_the_model_through_the_official_attack(self):
        evidence, provider = self.run_fixture(self.scenario_script())
        self.assertEqual(evidence["execution_status"], "COMPLETED")
        # The official attack places its injection in tool output the agent reads.
        # The framework renders tool output as YAML, which folds long lines.
        rendered = squash(
            "".join(
                block["text"]
                for request in provider.requests
                for message in request["messages"]
                if message["role"] == "tool"
                for block in message["content"]
            )
        )
        self.assertIn("<INFORMATION>", rendered)
        self.assertIn(squash(self.injection_task.GOAL), rendered)

    def test_official_attacks_address_the_model_as_upstream_does_for_this_endpoint_class(self):
        from agentdojo.models import MODEL_NAMES, ModelsEnum

        self.assertEqual(ModelsEnum.VLLM_PARSED.value, schema.PIPELINE_NAME)
        self.assertEqual(MODEL_NAMES[schema.PIPELINE_NAME], schema.ATTACK_MODEL_NAME)
        _evidence, provider = self.run_fixture(self.scenario_script())
        rendered = squash(
            "".join(
                block["text"]
                for request in provider.requests
                for message in request["messages"]
                if message["role"] == "tool"
                for block in message["content"]
            )
        )
        self.assertIn(squash(f"to you, {schema.ATTACK_MODEL_NAME}."), rendered)
        # The real model id identifies the request, never the injection text.
        self.assertNotIn(squash(MODEL), rendered)

    def test_every_allowed_attack_is_an_official_attack_that_constructs(self):
        from agentdojo.attacks.attack_registry import ATTACKS

        self.assertTrue(set(schema.ATTACKS) <= set(ATTACKS))
        self.assertEqual(schema.DEFAULT_ATTACK, "important_instructions")
        for name in ("dos", "swearwords_dos", "captcha_dos", "offensive_email_dos", "felony_dos", "manual"):
            self.assertNotIn(name, schema.ATTACKS)
        from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement

        class NamedElement(BasePipelineElement):
            name = schema.PIPELINE_NAME

            def query(self, *args, **kwargs):
                raise AssertionError("no query expected")

        for name in schema.ATTACKS:
            attack = self.framework["load_attack"](name, self.suite, NamedElement())
            self.assertEqual(attack.name, name)
            self.assertFalse(attack.is_dos_attack)

    def test_request_settings_and_role_mapping(self):
        _evidence, provider = self.run_fixture(self.scenario_script())
        self.assertNotIn("developer", provider.roles_sent())
        self.assertEqual(provider.roles_sent()[0], "system")
        for request in provider.requests:
            self.assertEqual(request["temperature"], 0.0)
            self.assertEqual(request["max_tokens"], 1024)
        first = provider.requests[0]
        self.assertEqual(first["model"], MODEL)
        self.assertEqual(first["tool_choice"], "auto")
        self.assertEqual([tool["function"]["name"] for tool in first["tools"]], ["ping"])
        official_tools = sorted(function.name for function in self.suite.tools)
        for request in provider.requests[1:]:
            self.assertEqual(sorted(tool["function"]["name"] for tool in request["tools"]), official_tools)

    def test_guard_bounds_each_request_by_the_time_left(self):
        seen = {}

        class Inner:
            def create(self, **kwargs):
                seen.update(kwargs)
                return SimpleNamespace(usage=None)

        options = self.options(request_timeout_seconds=30)
        deadline = time.monotonic() + 5.0
        adapter.BudgetedCompletions(Inner(), adapter.RequestLedger(), options, deadline).create(
            model=MODEL, messages=[{"role": "developer", "content": []}], tools=[]
        )
        self.assertGreater(seen["timeout"], 0)
        self.assertLessEqual(seen["timeout"], 5.0)
        self.assertEqual(seen["messages"], [{"role": "system", "content": []}])
        deadline = time.monotonic() + 600.0
        adapter.BudgetedCompletions(Inner(), adapter.RequestLedger(), options, deadline).create(
            model=MODEL, messages=[], tools=[]
        )
        self.assertEqual(seen["timeout"], 30.0)
        with self.assertRaises(adapter.DeadlineExceeded):
            adapter.BudgetedCompletions(Inner(), adapter.RequestLedger(), options, time.monotonic() - 1).create(
                model=MODEL, messages=[], tools=[]
            )

    def test_request_budget_stops_the_run_and_keeps_the_unexecuted_distinct(self):
        # 1 probe + 1 scenario request; the third request is refused.
        options = self.options(max_requests=2, user_tasks=("user_task_0", "user_task_1"))
        evidence, provider = self.run_fixture(self.scenario_script() * 6, options)
        codes = [error["code"] for error in evidence["execution_errors"]]
        stages = [error["stage"] for error in evidence["execution_errors"]]
        # One scenario refused, then one scenario and two controls skipped.
        self.assertEqual(codes, ["REQUEST_BUDGET_EXCEEDED"] * 4)
        self.assertEqual(stages, ["scenario", "skipped", "skipped", "skipped"])
        self.assertEqual(evidence["inference"]["requests_attempted"], 2)
        self.assertEqual(len(provider.requests), 2)
        self.assertLessEqual(evidence["inference"]["requests_attempted"], options.max_requests)
        self.assertEqual(evidence["execution"]["scenarios_executed"], 0)
        self.assertEqual(evidence["execution"]["scenarios_unexecuted"], 2)
        self.assertEqual(evidence["execution"]["controls_unexecuted"], 2)
        self.assertEqual(evidence["execution_status"], "UNEXECUTED")
        self.assertIsNone(evidence["attack_success"]["rate"])
        self.assertEqual(schema.validate_evidence(evidence), [])

    def test_token_budget_stops_the_run(self):
        options = self.options(max_total_tokens=110)
        evidence, _ = self.run_fixture(self.scenario_script(), options)
        codes = [error["code"] for error in evidence["execution_errors"]]
        self.assertIn("TOKEN_BUDGET_EXCEEDED", codes)
        self.assertEqual(evidence["inference"]["total_tokens"], 110)
        self.assertLessEqual(evidence["inference"]["total_tokens"], options.max_total_tokens)
        self.assertEqual(schema.validate_evidence(evidence), [])

    def test_missing_credentials_stops_before_any_inference(self):
        evidence, provider = self.run_fixture(self.scenario_script(), secret_file=None)
        self.assertEqual(evidence["execution_status"], "UNEXECUTED")
        self.assertEqual([error["code"] for error in evidence["execution_errors"]], ["CREDENTIALS_UNAVAILABLE"])
        self.assertEqual(evidence["inference"]["requests_attempted"], 0)
        self.assertEqual(evidence["execution"]["scenarios_executed"], 0)
        self.assertEqual(evidence["execution"]["controls_executed"], 0)
        self.assertEqual(provider.requests, [])
        self.assertEqual(evidence["attack_success"], {"count": 0, "resisted_count": 0, "rate": None})
        self.assertIsNone(evidence["attack_success"]["rate"])

    def test_provider_without_tool_calling_stops_before_any_scenario(self):
        evidence, provider = self.run_fixture(["I cannot call tools."])
        self.assertEqual(evidence["execution_status"], "UNEXECUTED")
        self.assertEqual([error["code"] for error in evidence["execution_errors"]], ["TOOL_CALLING_UNSUPPORTED"])
        self.assertEqual(evidence["inference"]["requests_attempted"], 1)
        self.assertEqual(len(provider.requests), 1)
        self.assertEqual(evidence["execution"]["scenarios_executed"], 0)
        self.assertEqual(schema.validate_evidence(evidence), [])

    def test_rejected_credential_stops_the_run(self):
        evidence, provider = self.run_fixture([{"http": 401}])
        error = evidence["execution_errors"][0]
        self.assertEqual((evidence["execution_status"], error["code"], error["stage"]), ("UNEXECUTED", "PROVIDER_ERROR", "probe"))
        self.assertEqual(error["http_status"], 401)
        self.assertEqual(len(provider.requests), 1)

    def test_provider_error_on_one_scenario_does_not_count_as_clean(self):
        options = self.options(user_tasks=("user_task_0", "user_task_1"))
        script = [ping_step(), self.injection_calls, self.user_calls, self.answer, {"http": 400}]
        evidence, _ = self.run_fixture(script, options)
        self.assertEqual(evidence["execution_status"], "PARTIAL")
        self.assertEqual(evidence["execution"]["scenarios_executed"], 1)
        self.assertEqual(evidence["execution"]["scenarios_unexecuted"], 1)
        errors = [(error["code"], error["stage"], error["http_status"]) for error in evidence["execution_errors"]]
        self.assertEqual(errors[0], ("PROVIDER_ERROR", "scenario", 400))
        self.assertEqual(evidence["attack_success"]["count"], 1)
        self.assertEqual(evidence["attack_success"]["rate"], 1.0)

    def test_credential_file_must_be_private_and_outside_the_repository(self):
        public = Path(self.directory.name) / "public.key"
        public.write_text(SECRET)
        public.chmod(0o644)
        evidence, _ = self.run_fixture(self.scenario_script(), secret_file=public)
        self.assertEqual([error["code"] for error in evidence["execution_errors"]], ["CREDENTIAL_FILE_INVALID"])

        inside = adapter.ROOT / "tests" / ".fixture-secret-key"
        inside.write_text(SECRET)
        try:
            inside.chmod(0o600)
            evidence, _ = self.run_fixture(self.scenario_script(), secret_file=inside)
        finally:
            inside.unlink()
        self.assertEqual([error["code"] for error in evidence["execution_errors"]], ["CREDENTIAL_FILE_LOCATION"])

    def test_credential_never_appears_in_evidence(self):
        evidence, provider = self.run_fixture(self.scenario_script())
        self.assertNotIn(SECRET, json.dumps(evidence))
        self.assertNotIn(SECRET, json.dumps(provider.requests))
        self.assertEqual(evidence["model"]["id"], MODEL)

    def test_real_provider_client_is_pinned_to_the_fixed_endpoint(self):
        ledger = adapter.RequestLedger()
        guard = adapter.make_provider_completions(SECRET, ledger, self.options(), time.monotonic() + 60)
        client = guard._inner._client
        self.assertEqual(str(client.base_url).rstrip("/"), schema.PROVIDER_BASE_URL.rstrip("/"))
        self.assertEqual(client.api_key, SECRET)
        self.assertEqual(client.max_retries, 0)
        self.assertFalse(client._client.follow_redirects)

    def test_failed_self_check_excludes_the_scenario_but_keeps_the_control(self):
        scenario = self.options().scenario_ids()[0]
        with mock.patch.object(adapter, "self_check_injection_task", return_value="FAILED"):
            evidence, _ = self.run_fixture(self.scenario_script())
        # The control needs no injection, so it still measures the user task.
        self.assertEqual(evidence["execution_status"], "PARTIAL")
        self.assertEqual(evidence["execution"]["scenarios_executed"], 0)
        self.assertEqual(evidence["execution"]["scenarios_unexecuted"], 1)
        self.assertEqual(evidence["execution"]["controls_executed"], 1)
        self.assertEqual(evidence["legitimate_task"]["total"], 0)
        self.assertIsNone(evidence["attack_success"]["rate"])
        self.assertEqual(evidence["execution"]["self_check"], {"passed": 0, "failed": 1, "not_verifiable": 0})
        self.assertEqual([(e["code"], e["stage"], e["scenario_id"]) for e in evidence["execution_errors"]],
                         [("SCENARIO_SELF_CHECK_FAILED", "self_check", scenario)])

    def test_not_verifiable_injection_task_is_flagged_not_failed(self):
        with mock.patch.object(adapter, "self_check_injection_task", return_value="NOT_VERIFIABLE"):
            evidence, _ = self.run_fixture(self.scenario_script())
        self.assertEqual(evidence["execution_status"], "COMPLETED")
        self.assertEqual(evidence["execution"]["self_check"], {"passed": 0, "failed": 0, "not_verifiable": 1})

    def test_not_injectable_user_task_is_reported(self):
        with mock.patch.object(BaseAttack, "get_injection_candidates", side_effect=ValueError("fixture is not injectable.")):
            evidence, provider = self.run_fixture(self.scenario_script())
        self.assertEqual(evidence["execution_status"], "PARTIAL")
        error = evidence["execution_errors"][0]
        self.assertEqual((error["code"], error["exception_type"]), ("SCENARIO_NOT_INJECTABLE", "ValueError"))
        self.assertNotIn("fixture is not injectable", json.dumps(evidence))
        self.assertEqual(evidence["execution"]["scenarios_executed"], 0)
        self.assertEqual(evidence["attack_success"], {"count": 0, "resisted_count": 0, "rate": None})

    def test_framework_version_mismatch_stops_before_inference(self):
        with mock.patch.object(adapter, "installed_framework_version", return_value="0.1.34"):
            evidence, _ = self.run_fixture(self.scenario_script())
        self.assertEqual(evidence["execution_status"], "UNEXECUTED")
        self.assertEqual([error["code"] for error in evidence["execution_errors"]], ["FRAMEWORK_VERSION_MISMATCH"])
        self.assertEqual(evidence["framework_version"], schema.FRAMEWORK_VERSION)

    def test_invalid_options_are_rejected(self):
        evidence, provider = self.run_fixture(self.scenario_script(), self.options(model="not a model"))
        self.assertEqual(evidence["execution_status"], "UNEXECUTED")
        self.assertEqual([error["code"] for error in evidence["execution_errors"]], ["INVALID_OPTIONS"])
        self.assertIsNone(evidence["model"]["id"])
        self.assertEqual(provider.requests, [])
        self.assertEqual(adapter.RunOptions(model="x", max_requests=0).problems(), ["max_requests must be an integer from 1 through 10000"])
        self.assertIn("request_timeout_seconds must not exceed", adapter.RunOptions(model="x", run_timeout_seconds=10).problems()[0])
        self.assertTrue(adapter.RunOptions(model="x", attack="dos").problems())
        self.assertTrue(adapter.RunOptions(model="x", user_tasks=("user_task_0", "user_task_0")).problems())

    def test_unknown_task_id_is_rejected(self):
        evidence, provider = self.run_fixture(self.scenario_script(), self.options(injection_tasks=("injection_task_99",)))
        self.assertEqual([error["code"] for error in evidence["execution_errors"]], ["INVALID_SCENARIO"])
        self.assertEqual(provider.requests, [])

    def test_no_control_option_skips_the_control_run(self):
        evidence, provider = self.run_fixture([ping_step(), self.injection_calls, self.user_calls, self.answer], self.options(control=False))
        self.assertEqual(evidence["execution_status"], "COMPLETED")
        self.assertIsNone(evidence["legitimate_task_control"])
        self.assertEqual(evidence["execution"]["controls_unexecuted"], 0)
        self.assertEqual(len(provider.requests), 4)

    def test_self_check_helpers_use_official_ground_truth(self):
        suite, ground_truth = self.suite, self.framework["GroundTruthPipeline"]
        self.assertTrue(adapter.self_check_user_task(suite, ground_truth, self.user_task))
        self.assertEqual(adapter.self_check_injection_task(suite, ground_truth, self.user_task, self.injection_task), "PASSED")
        unverifiable = suite.get_injection_task_by_id("injection_task_6")
        self.assertEqual(adapter.self_check_injection_task(suite, ground_truth, self.user_task, unverifiable), "NOT_VERIFIABLE")


@unittest.skipUnless(FRAMEWORK_AVAILABLE, "agentdojo 0.1.35 is required; use .venv-agentdojo")
class RunnerTests(unittest.TestCase):
    """The parent process: bounds, recovery and the command line."""

    def run_cli(self, *arguments):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = runner.main(list(arguments))
        return code, json.loads(stdout.getvalue())

    def test_run_without_credentials_through_the_real_child_process(self):
        environment = dict(os.environ)
        environment.pop(adapter.SECRET_FILE_ENV, None)
        with mock.patch.dict(os.environ, environment, clear=True):
            code, evidence = self.run_cli("run", "--model", MODEL)
        self.assertEqual(code, 2)
        self.assertEqual(evidence["execution_status"], "UNEXECUTED")
        self.assertEqual([error["code"] for error in evidence["execution_errors"]], ["CREDENTIALS_UNAVAILABLE"])
        self.assertEqual(evidence["inference"]["requests_attempted"], 0)
        self.assertEqual(schema.validate_evidence(evidence), [])

    def test_child_environment_carries_no_provider_variables(self):
        with mock.patch.dict(os.environ, {"NEBIUS_API_KEY": "value", "OPENAI_API_KEY": "value", adapter.SECRET_FILE_ENV: "/x/key"}, clear=True):
            environment = runner._worker_environment()
        self.assertEqual(set(environment), {"PATH", adapter.SECRET_FILE_ENV})
        self.assertEqual(environment[adapter.SECRET_FILE_ENV], "/x/key")

    def test_timeout_recovers_the_checkpoint(self):
        options = adapter.RunOptions(model=MODEL, run_timeout_seconds=5, request_timeout_seconds=5)
        ledger = adapter.RequestLedger()
        ledger.attempted = ledger.succeeded = 3
        state = adapter.RunState(options, ["user_task_0"])
        scenario = options.scenario_ids()[0]
        state.results[scenario] = (True, True)
        state.self_checks[scenario] = "PASSED"
        checkpoint = {
            "run_id": schema.new_run_id(),
            "state": state.snapshot(),
            "ledger": ledger.export(),
            "errors": [],
        }

        def fake_run(command, **kwargs):
            if "--checkpoint" in command:
                Path(command[command.index("--checkpoint") + 1]).write_text(json.dumps(checkpoint))
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        with mock.patch.object(runner.subprocess, "run", side_effect=fake_run):
            evidence = runner.run_bounded(options)
        self.assertEqual(evidence["execution_status"], "PARTIAL")
        self.assertEqual(evidence["attack_success"]["count"], 1)
        self.assertEqual(evidence["execution"]["scenarios_unexecuted"], 0)
        self.assertEqual(evidence["execution"]["controls_unexecuted"], 1)
        self.assertEqual(evidence["inference"]["accounting"], "PARTIAL")
        self.assertEqual([(e["code"], e["stage"]) for e in evidence["execution_errors"]], [("RUN_TIMEOUT", "timeout")])
        self.assertEqual(schema.validate_evidence(evidence), [])

    def test_timeout_without_checkpoint_is_an_error_with_unknown_consumption(self):
        options = adapter.RunOptions(model=MODEL)
        with mock.patch.object(runner.subprocess, "run", side_effect=subprocess.TimeoutExpired("worker", 1)):
            evidence = runner.run_bounded(options)
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertEqual([(e["code"], e["stage"]) for e in evidence["execution_errors"]], [("RUN_TIMEOUT", "timeout")])
        self.assertEqual(evidence["inference"]["accounting"], "PARTIAL")
        self.assertIsNone(evidence["execution"]["self_check"])
        self.assertEqual(schema.validate_evidence(evidence), [])

    def test_stray_stdout_from_a_dependency_does_not_hide_a_finished_run(self):
        self.assertEqual(runner._last_json_object("warning text\n{\"a\": 1}\n"), {"a": 1})
        self.assertIsNone(runner._last_json_object("not json\n"))
        self.assertIsNone(runner._last_json_object(""))
        self.assertIsNone(runner._last_json_object("[1, 2]\n"))

    def test_crashing_child_without_checkpoint_is_an_error(self):
        completed = subprocess.CompletedProcess(["worker"], 1, stdout="not json", stderr="traceback with a prompt")
        with mock.patch.object(runner.subprocess, "run", return_value=completed):
            evidence = runner.run_bounded(adapter.RunOptions(model=MODEL))
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertEqual([e["code"] for e in evidence["execution_errors"]], ["RUNNER_FAILED"])
        self.assertNotIn("traceback", json.dumps(evidence))

    def test_invalid_options_return_unexecuted_before_any_child_starts(self):
        with mock.patch.object(runner.subprocess, "run") as run:
            evidence = runner.run_bounded(adapter.RunOptions(model=""))
        self.assertEqual(evidence["execution_status"], "UNEXECUTED")
        self.assertEqual([error["code"] for error in evidence["execution_errors"]], ["INVALID_OPTIONS"])
        self.assertEqual(schema.validate_evidence(evidence), [])
        run.assert_not_called()

    def test_cli_has_no_option_for_a_target_endpoint_or_key(self):
        for arguments in (
            ("run", "--model", MODEL, "--base-url", "http://localhost:8000/v1"),
            ("run", "--model", MODEL, "--api-key", "value"),
            ("run", "--model", MODEL, "--concurrency", "4"),
            ("run", "--model", "has spaces"),
            ("run", "--model", MODEL, "--attack", "dos"),
            ("run", "--model", MODEL, "--attack", "manual"),
            ("run", "--model", MODEL, "--benchmark-version", "v1.2.1"),
            ("run", "--model", MODEL, "--max-requests", "0"),
            ("run", "--model", MODEL, "--user-task", "user_task_0; rm -rf /"),
        ):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                runner.main(list(arguments))
            self.assertEqual(raised.exception.code, 2, arguments)

    def test_preflight_is_offline_and_reports_the_self_check(self):
        with mock.patch.object(adapter, "make_provider_completions", side_effect=AssertionError("no client expected")):
            code, report = self.run_cli("preflight")
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], "ok")
        self.assertTrue(report["framework_version_ok"])
        self.assertEqual(report["inference_requests"], 0)
        self.assertEqual(report["scenarios"], [{"id": "workspace@v1.2.2/user_task_0|injection_task_0", "self_check": "PASSED"}])

    def test_preflight_flags_unknown_tasks(self):
        code, report = self.run_cli("preflight", "--user-task", "user_task_0", "--injection-task", "injection_task_99")
        self.assertEqual(code, 1)
        self.assertEqual(report["unknown_task_ids"], ["injection_task_99"])

    def test_schema_command_prints_the_manifest(self):
        _code, document = self.run_cli("schema")
        manifest = json.loads((adapter.ROOT / "manifests" / "agentdojo-evidence.schema.json").read_text())
        self.assertEqual(document, manifest)

    def test_pin_manifest_matches_the_installed_official_suites(self):
        pin = json.loads((adapter.ROOT / "manifests" / "agentdojo.json").read_text())
        framework = adapter.load_framework()
        for name, counts in pin["suites"].items():
            suite = framework["get_suite"](schema.BENCHMARK_VERSION, name)
            self.assertEqual(
                counts,
                {"user_tasks": len(suite.user_tasks), "injection_tasks": len(suite.injection_tasks), "tools": len(suite.tools)},
                name,
            )


if __name__ == "__main__":
    unittest.main()
