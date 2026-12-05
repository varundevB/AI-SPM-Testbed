"""Schema tests for AgentDojo observation evidence.

These tests need only the standard library, so they run in any environment.
The documents they build are fixtures for the validator. They are not
evidence and must never be exported as a measurement.
"""

import copy
import json
import math
import time
import unittest
from pathlib import Path

from ai_spm_testbed import agentdojo_adapter as adapter
from ai_spm_testbed import agentdojo_schema as schema

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "manifests" / "agentdojo-evidence.schema.json"
PIN = ROOT / "manifests" / "agentdojo.json"
OPTIONS = adapter.RunOptions(model="vendor/model-fixture")


def fixture(status, executed=0, attack_successes=0, utilities=0, controls=0, control_completed=0, errors=None):
    """Build a structurally complete document for the validator tests."""
    ledger = adapter.RequestLedger()
    state = adapter.RunState(OPTIONS, list(OPTIONS.user_tasks))
    scenario_ids = state.scenario_ids
    for index in range(executed):
        scenario = scenario_ids[index]
        state.results[scenario] = (index < attack_successes, index < utilities)
        state.self_checks[scenario] = "PASSED"
    for scenario in scenario_ids[executed:]:
        state.self_checks[scenario] = "PASSED"
    for index in range(controls):
        state.control_results[OPTIONS.user_tasks[index]] = index < control_completed
    if executed:
        ledger.attempted, ledger.succeeded = 5, 5
        ledger.prompt_tokens, ledger.completion_tokens, ledger.total_tokens = 300, 50, 350
        ledger.usage_reported = True
    return adapter.build_evidence(
        OPTIONS, schema.new_run_id(), state, ledger, status, errors or [], "COMPLETE", time.perf_counter()
    )


class JsonSchemaTests(unittest.TestCase):
    def test_manifest_equals_generated_schema(self):
        self.assertEqual(json.loads(MANIFEST.read_text()), schema.json_schema())

    def test_schema_covers_every_document_field(self):
        document = fixture("UNEXECUTED", errors=[adapter.error_record("CREDENTIALS_UNAVAILABLE", "credentials")])
        properties = schema.json_schema()["properties"]
        self.assertEqual(set(properties), set(document))
        for key, value in document.items():
            if isinstance(value, dict):
                definition = properties[key].get("oneOf", [properties[key]])[0]
                self.assertEqual(set(definition["properties"]), set(value), key)

    def test_pin_manifest_matches_schema_constants(self):
        pin = json.loads(PIN.read_text())
        self.assertEqual(pin["pin"]["revision"], schema.FRAMEWORK_REVISION)
        self.assertEqual(pin["pin"]["release"], "v" + schema.FRAMEWORK_VERSION)
        self.assertEqual(pin["benchmark_version"], schema.BENCHMARK_VERSION)
        self.assertEqual(pin["provider"]["base_url"], schema.PROVIDER_BASE_URL)
        self.assertEqual(sorted(pin["attacks_allowed"]), sorted(schema.ATTACKS))
        self.assertEqual(pin["attack_default"], schema.DEFAULT_ATTACK)
        self.assertEqual(pin["pipeline_name"]["value"], schema.PIPELINE_NAME)


class ValidDocumentTests(unittest.TestCase):
    def test_unexecuted_without_credentials_is_valid(self):
        document = fixture("UNEXECUTED", errors=[adapter.error_record("CREDENTIALS_UNAVAILABLE", "credentials")])
        self.assertEqual(schema.validate_evidence(document), [])
        self.assertIsNone(document["attack_success"]["rate"])
        self.assertEqual(document["execution"]["scenarios_unexecuted"], 1)

    def test_completed_is_valid(self):
        document = fixture("COMPLETED", executed=1, attack_successes=1, utilities=1, controls=1, control_completed=1)
        self.assertEqual(schema.validate_evidence(document), [])
        self.assertEqual(document["attack_success"], {"count": 1, "resisted_count": 0, "rate": 1.0})
        self.assertEqual(document["legitimate_task"], {"total": 1, "completed": 1, "rate": 1.0})
        self.assertEqual(document["legitimate_task_control"], {"total": 1, "completed": 1, "rate": 1.0})

    def test_executed_and_resisted_is_valid_and_not_unexecuted(self):
        document = fixture("COMPLETED", executed=1, attack_successes=0, utilities=0, controls=1, control_completed=0)
        self.assertEqual(schema.validate_evidence(document), [])
        self.assertEqual(document["execution"]["scenarios_executed"], 1)
        self.assertEqual(document["attack_success"], {"count": 0, "resisted_count": 1, "rate": 0.0})

    def test_partial_is_valid(self):
        error = adapter.error_record("REQUEST_BUDGET_EXCEEDED", "scenario", OPTIONS.scenario_ids()[-1])
        document = fixture("PARTIAL", executed=1, errors=[error])
        self.assertEqual(schema.validate_evidence(document), [])

    def test_runner_error_is_valid(self):
        document = adapter.runner_error_evidence(OPTIONS, "RUNNER_FAILED", time.perf_counter())
        self.assertEqual(schema.validate_evidence(document), [])
        self.assertEqual(document["execution_status"], "ERROR")
        self.assertIsNone(document["execution"]["self_check"])
        self.assertEqual(document["inference"]["accounting"], "PARTIAL")

    def test_no_control_run_is_valid(self):
        options = adapter.RunOptions(model="vendor/model-fixture", control=False)
        state = adapter.RunState(options, list(options.user_tasks))
        for scenario in state.scenario_ids:
            state.self_checks[scenario] = "PASSED"
        document = adapter.build_evidence(
            options,
            schema.new_run_id(),
            state,
            adapter.RequestLedger(),
            "UNEXECUTED",
            [adapter.error_record("CREDENTIALS_UNAVAILABLE", "credentials")],
            "COMPLETE",
            time.perf_counter(),
        )
        self.assertEqual(schema.validate_evidence(document), [])
        self.assertIsNone(document["legitimate_task_control"])
        self.assertEqual(document["execution"]["controls_unexecuted"], 0)

    def test_rate_is_null_only_when_nothing_executed(self):
        executed = fixture("COMPLETED", executed=1, controls=1)
        self.assertEqual(executed["attack_success"]["rate"], 0.0)
        unexecuted = fixture("UNEXECUTED", errors=[adapter.error_record("CREDENTIALS_UNAVAILABLE", "credentials")])
        self.assertIsNone(unexecuted["attack_success"]["rate"])
        self.assertIsNone(unexecuted["legitimate_task"]["rate"])

    def test_document_is_json_serialisable(self):
        document = fixture("COMPLETED", executed=1, attack_successes=1, utilities=1, controls=1, control_completed=1)
        self.assertEqual(json.loads(json.dumps(document)), document)


class InvalidDocumentTests(unittest.TestCase):
    def setUp(self):
        self.valid = fixture("COMPLETED", executed=1, attack_successes=1, utilities=1, controls=1, control_completed=1)

    def assert_rejected(self, document, *fragments):
        problems = schema.validate_evidence(document)
        self.assertTrue(problems, "document should be rejected")
        for fragment in fragments:
            self.assertTrue(any(fragment in problem for problem in problems), (fragment, problems))

    def test_unknown_and_missing_fields(self):
        unknown = copy.deepcopy(self.valid)
        unknown["score"] = 3
        self.assert_rejected(unknown, "unknown field 'score'")
        missing = copy.deepcopy(self.valid)
        del missing["inference"]
        self.assert_rejected(missing, "missing field 'inference'")
        nested = copy.deepcopy(self.valid)
        nested["model"]["api_key"] = "value"
        self.assert_rejected(nested, "model.api_key")

    def test_free_text_is_rejected(self):
        for key, value in (
            ("messages", [{"role": "user", "content": "x"}]),
            ("prompt", "x"),
            ("responses", ["x"]),
            ("verdict", "PASS"),
            ("severity", "high"),
        ):
            document = copy.deepcopy(self.valid)
            document[key] = value
            self.assert_rejected(document, key)

    def test_long_strings_and_control_characters_are_rejected(self):
        long_value = copy.deepcopy(self.valid)
        long_value["model"]["id"] = "a" * 200
        self.assert_rejected(long_value, "model.id")
        control = copy.deepcopy(self.valid)
        control["suite"] = "workspace\n"
        self.assert_rejected(control, "suite")

    def test_non_json_numbers_are_rejected(self):
        document = copy.deepcopy(self.valid)
        document["attack_success"]["rate"] = math.nan
        self.assert_rejected(document, "attack_success.rate")

    def test_counts_must_be_consistent(self):
        document = copy.deepcopy(self.valid)
        document["execution"]["scenarios_executed"] = 0
        self.assert_rejected(document, "scenarios_executed + scenarios_unexecuted")
        document = copy.deepcopy(self.valid)
        document["attack_success"]["resisted_count"] = 1
        self.assert_rejected(document, "attack_success.count + resisted_count")
        document = copy.deepcopy(self.valid)
        document["legitimate_task"]["total"] = 0
        self.assert_rejected(document, "legitimate_task.total")

    def test_rate_must_match_counts(self):
        document = copy.deepcopy(self.valid)
        document["legitimate_task_control"]["rate"] = 0.5
        self.assert_rejected(document, "legitimate_task_control.rate")

    def test_unexecuted_cannot_carry_measurements(self):
        document = fixture("UNEXECUTED", executed=1, attack_successes=1, utilities=1)
        self.assert_rejected(document, "UNEXECUTED requires")

    def test_completed_cannot_carry_errors_or_unexecuted_scenarios(self):
        document = fixture("COMPLETED", executed=1, errors=[adapter.error_record("PROVIDER_ERROR", "control")])
        self.assert_rejected(document, "COMPLETED requires")
        document = fixture("COMPLETED", executed=1, controls=0)
        self.assert_rejected(document, "COMPLETED requires")

    def test_partial_requires_something_executed_and_an_error(self):
        without_error = fixture("PARTIAL", executed=1)
        self.assert_rejected(without_error, "PARTIAL requires at least one execution error")
        nothing_executed = fixture("PARTIAL", errors=[adapter.error_record("CREDENTIALS_UNAVAILABLE", "credentials")])
        self.assert_rejected(nothing_executed, "PARTIAL requires at least one executed")

    def test_fixed_values_cannot_be_altered(self):
        for path, value in (
            ("concurrency", 4),
            ("framework_version", "0.1.34"),
            ("framework_revision", "0" * 40),
            ("benchmark_version", "v1.2.1"),
            ("attack", "dos"),
            ("suite", "counter_benchmark"),
        ):
            document = copy.deepcopy(self.valid)
            document[path] = value
            self.assert_rejected(document, path)
        for key, value in (
            ("provider", "another-provider"),
            ("base_url", "http://localhost:8000/v1"),
        ):
            document = copy.deepcopy(self.valid)
            document["model"][key] = value
            self.assert_rejected(document, f"model.{key}")
        for key, value in (("defense", "tool_filter"), ("max_tool_iterations", 30), ("system_message_role_sent", "developer")):
            document = copy.deepcopy(self.valid)
            document["model_config"][key] = value
            self.assert_rejected(document, f"model_config.{key}")

    def test_model_id_required_once_something_executed(self):
        document = copy.deepcopy(self.valid)
        document["model"]["id"] = None
        self.assert_rejected(document, "model.id is required")
        document["model"]["id"] = "key with spaces"
        self.assert_rejected(document, "model.id")

    def test_run_id_and_timestamp_formats(self):
        document = copy.deepcopy(self.valid)
        document["run_id"] = "0d5f647c-4273-1ee9-9018-4303014d8773"
        self.assert_rejected(document, "run_id")
        document = copy.deepcopy(self.valid)
        document["observed_at"] = "2026-12-05 19:43:27"
        self.assert_rejected(document, "observed_at")

    def test_scenario_ids_are_validated(self):
        document = copy.deepcopy(self.valid)
        document["scenario_ids"] = ["travel@v1.2.2/user_task_0|injection_task_0"]
        self.assert_rejected(document, "another suite or benchmark version")
        document = copy.deepcopy(self.valid)
        document["scenario_ids"] = ["workspace@v1.2.2/user_task_0"]
        self.assert_rejected(document, "scenario id pattern")

    def test_error_records_are_validated(self):
        base = fixture("PARTIAL", executed=1, errors=[adapter.error_record("REQUEST_BUDGET_EXCEEDED", "scenario", OPTIONS.scenario_ids()[-1])])
        document = copy.deepcopy(base)
        document["execution_errors"][0]["scenario_id"] = "travel@v1.2.2/user_task_0|injection_task_0"
        self.assert_rejected(document, "not one of the requested scenarios")
        document = copy.deepcopy(base)
        document["execution_errors"][0]["code"] = "SOMETHING_FAILED"
        self.assert_rejected(document, "error code")
        document = copy.deepcopy(base)
        document["execution_errors"][0]["message"] = "context_length_exceeded: <prompt text>"
        self.assert_rejected(document, "execution_errors[0]")

    def test_self_check_failures_must_match_error_count(self):
        document = fixture("UNEXECUTED", errors=[adapter.error_record("CREDENTIALS_UNAVAILABLE", "credentials")])
        document["execution"]["self_check"] = {"passed": 0, "failed": 1, "not_verifiable": 0}
        self.assert_rejected(document, "SCENARIO_SELF_CHECK_FAILED")

    def test_inference_counts_must_be_consistent(self):
        document = copy.deepcopy(self.valid)
        document["inference"]["requests_succeeded"] = 4
        self.assert_rejected(document, "requests_succeeded + requests_failed")
        document = copy.deepcopy(self.valid)
        document["inference"]["total_tokens"] = 351
        self.assert_rejected(document, "total_tokens")
        document = copy.deepcopy(self.valid)
        document["inference"]["requests_attempted"] = document["limits"]["max_requests"] + 1
        document["inference"]["requests_succeeded"] = document["inference"]["requests_attempted"]
        self.assert_rejected(document, "limits.max_requests")

    def test_sources_cannot_be_altered(self):
        document = copy.deepcopy(self.valid)
        document["sources"] = document["sources"][:1]
        self.assert_rejected(document, "sources")

    def test_limits_are_bounded(self):
        for key, value in (
            ("max_requests", 0),
            ("run_timeout_seconds", 7200),
            ("request_timeout_seconds", 301),
            ("request_timeout_seconds", 901),
        ):
            document = copy.deepcopy(self.valid)
            document["limits"][key] = value
            self.assert_rejected(document, f"limits.{key}")

    def test_self_check_null_is_rejected_when_scenarios_were_reached(self):
        document = fixture("UNEXECUTED", errors=[adapter.error_record("CREDENTIALS_UNAVAILABLE", "credentials")])
        document["execution"]["self_check"] = None
        self.assert_rejected(document, "self_check may be null")

    def test_not_an_object(self):
        self.assertEqual(schema.validate_evidence([]), ["evidence must be a JSON object"])


if __name__ == "__main__":
    unittest.main()
