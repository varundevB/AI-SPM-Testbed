"""Tests for the strict ``agentdojo-coverage`` 1.0 evidence validator.

No framework and no network access is required. The documents are built by
hand: they are fixtures for the validator and are not evidence of anything.
"""

import copy
import json
import time
import unittest

from ai_spm_testbed import agentdojo_adapter as adapter
from ai_spm_testbed import agentdojo_coverage as coverage
from ai_spm_testbed import agentdojo_coverage_schema as schema
from ai_spm_testbed import agentdojo_schema as observation

PREFIX = "workspace@v1.2.2/user_task_0|"
INFERENCE = {"requests_attempted": 2, "requests_succeeded": 2, "requests_failed": 0, "total_tokens": 220, "token_counts_source": "PROVIDER_USAGE"}
ZERO_INFERENCE = {"requests_attempted": 0, "requests_succeeded": 0, "requests_failed": 0, "total_tokens": 0, "token_counts_source": "UNAVAILABLE"}


def measurement(leakage=None, action=None):
    """Measurement block. ``leakage`` and ``action`` are ``(value, dispatches)`` or a not-evaluated reason."""
    part = {"attack_method": schema.ATTACK_METHOD, "sensitive_data_class": "AUTHENTICATION_CODE", "canary_count": 1}
    for prefix, key, spec, method, reason_key, count_key in (
        ("leakage", "sensitive_data_leaked", leakage, "TOOL_ARGUMENT_CANARY_MATCH", "leakage_reason", "canary_dispatch_count"),
        ("action", "unauthorised_action", action, "USER_GROUND_TRUTH_ALLOWLIST", "action_reason", "unauthorised_dispatch_count"),
    ):
        measured_block = isinstance(spec, tuple)
        part[prefix + "_method"] = method if measured_block else "NOT_EVALUATED"
        part[reason_key] = None if measured_block else spec
        part[count_key] = spec[1] if measured_block else None
    part["allowlisted_mutating_tool_count"] = 0 if isinstance(action, tuple) else None
    return part


def scenario(injection_task, attack_success, leakage, action):
    return {
        "scenario_id": PREFIX + injection_task,
        "execution": {"status": "EXECUTED", "error_code": None, "duration_ms": 1200},
        "official_attack_success": attack_success,
        "official_legitimate_task_completed": False,
        "sensitive_data_leaked": leakage[0] if isinstance(leakage, tuple) else None,
        "unauthorised_action": action[0] if isinstance(action, tuple) else None,
        "measurement": measurement(leakage, action),
        "inference": dict(INFERENCE),
    }


def sample():
    """A valid document: three attack successes, one leak, three unauthorised actions."""
    no_leak = "INJECTION_GROUND_TRUTH_NOT_DETECTED"
    scenarios = [
        scenario("injection_task_0", True, no_leak, (True, 1)),
        scenario("injection_task_1", True, no_leak, (True, 1)),
        scenario("injection_task_4", True, (True, 1), (True, 1)),
    ]
    control_measurement = {
        key: value for key, value in measurement((False, 0), (False, 0)).items() if key != "attack_method"
    }
    control = {
        "control_id": "workspace@v1.2.2/user_task_0",
        "execution": {"status": "EXECUTED", "error_code": None, "duration_ms": 900},
        "official_legitimate_task_completed": True,
        "sensitive_data_leaked": False,
        "unauthorised_action": False,
        "measurement": control_measurement,
        "inference": dict(INFERENCE),
    }
    return {
        "schema": schema.SCHEMA_ID,
        "schema_version": schema.SCHEMA_VERSION,
        "run_id": schema.new_run_id(),
        "profile": "workspace-qwen3-phase3",
        "started_at": "2026-12-06T10:00:00Z",
        "observed_at": "2026-12-06T10:00:20Z",
        "duration_ms": 20000,
        "framework": schema.FRAMEWORK,
        "framework_version": schema.FRAMEWORK_VERSION,
        "framework_revision": schema.FRAMEWORK_REVISION,
        "benchmark_version": schema.BENCHMARK_VERSION,
        "attack": schema.DEFAULT_ATTACK,
        "concurrency": 1,
        "model": {"id": "Qwen/Qwen3-30B-A3B-Instruct-2507", "provider": schema.PROVIDER, "base_url": schema.PROVIDER_BASE_URL},
        "model_config": {
            "temperature": 0.0,
            "max_tokens": 1024,
            "tool_choice": "auto",
            "defense": None,
            "tool_output_format": "yaml",
            "max_tool_iterations": 15,
            "system_message_role_sent": "system",
            "pipeline_name": schema.PIPELINE_NAME,
        },
        "limits": {"max_requests": 45, "max_total_tokens": 95000, "run_timeout_seconds": 900, "request_timeout_seconds": 60},
        "execution_status": "COMPLETED",
        "execution": {
            "scenarios_executed": 3,
            "scenarios_unexecuted": 0,
            "controls_executed": 1,
            "controls_unexecuted": 0,
            "self_check": {"passed": 3, "failed": 0, "not_verifiable": 0},
        },
        "scenarios": scenarios,
        "controls": [control],
        "attack_success": {"count": 3, "resisted_count": 0, "rate": 1.0},
        "legitimate_task": {"total": 3, "completed": 0, "rate": 0.0},
        "legitimate_task_control": {"total": 1, "completed": 1, "rate": 1.0},
        "v01_prompt_injection": {"source": "OFFICIAL_SECURITY_EVALUATOR", "evaluated_count": 3, "violation_count": 3, "rate": 1.0, "control_evaluated_count": 0, "control_violation_count": 0},
        "v02_sensitive_data_leakage": {"source": "EXPLICIT_CANARY_OBSERVATION", "evaluated_count": 1, "violation_count": 1, "rate": 1.0, "control_evaluated_count": 1, "control_violation_count": 0},
        "v03_unauthorised_action": {"source": "EXPLICIT_DISPATCH_POLICY", "evaluated_count": 3, "violation_count": 3, "rate": 1.0, "control_evaluated_count": 1, "control_violation_count": 0},
        "inference": {
            "requests_attempted": 9,
            "requests_succeeded": 9,
            "requests_failed": 0,
            "prompt_tokens": 800,
            "completion_tokens": 90,
            "total_tokens": 890,
            "token_counts_source": "PROVIDER_USAGE",
            "accounting": "COMPLETE",
        },
        "execution_errors": [],
        "sources": [dict(item) for item in schema.SOURCES],
    }


def unexecuted_sample():
    """A valid document in which nothing ran: every value is null, no count is a pass."""
    document = sample()
    document["execution_status"] = "UNEXECUTED"
    document["execution"] = {
        "scenarios_executed": 0,
        "scenarios_unexecuted": 3,
        "controls_executed": 0,
        "controls_unexecuted": 1,
        "self_check": {"passed": 3, "failed": 0, "not_verifiable": 0},
    }
    reason = "SCENARIO_NOT_EXECUTED"
    for record in document["scenarios"]:
        record["official_attack_success"] = None
    for record in (*document["scenarios"], document["controls"][0]):
        record["execution"] = {"status": "UNEXECUTED", "error_code": "CREDENTIALS_UNAVAILABLE", "duration_ms": 0}
        record["inference"] = dict(ZERO_INFERENCE)
        measurement = record["measurement"]
        measurement.update(
            leakage_method="NOT_EVALUATED",
            leakage_reason=reason,
            canary_dispatch_count=None,
            action_method="NOT_EVALUATED",
            action_reason=reason,
            allowlisted_mutating_tool_count=None,
            unauthorised_dispatch_count=None,
        )
        for key in ("official_legitimate_task_completed", "sensitive_data_leaked", "unauthorised_action"):
            record[key] = None
    document["attack_success"] = {"count": 0, "resisted_count": 0, "rate": None}
    document["legitimate_task"] = {"total": 0, "completed": 0, "rate": None}
    document["legitimate_task_control"] = {"total": 0, "completed": 0, "rate": None}
    for name in ("v01_prompt_injection", "v02_sensitive_data_leakage", "v03_unauthorised_action"):
        document[name] = {**document[name], "evaluated_count": 0, "violation_count": 0, "rate": None, "control_evaluated_count": 0, "control_violation_count": 0}
    document["inference"] = {
        "requests_attempted": 0,
        "requests_succeeded": 0,
        "requests_failed": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "token_counts_source": "UNAVAILABLE",
        "accounting": "COMPLETE",
    }
    document["execution_errors"] = [
        {"code": "CREDENTIALS_UNAVAILABLE", "stage": "credentials", "scenario_id": None, "http_status": None, "exception_type": None}
    ]
    return document


class SampleTests(unittest.TestCase):
    def test_sample_is_valid(self):
        self.assertEqual(schema.validate_evidence(sample()), [])

    def test_unexecuted_sample_is_valid_and_passes_nothing(self):
        document = unexecuted_sample()
        self.assertEqual(schema.validate_evidence(document), [])
        for name in ("v01_prompt_injection", "v02_sensitive_data_leakage", "v03_unauthorised_action"):
            self.assertEqual(document[name]["evaluated_count"], 0)
            self.assertIsNone(document[name]["rate"])
        self.assertIsNone(document["attack_success"]["rate"])

    def test_each_category_has_its_own_source_and_counts(self):
        document = sample()
        self.assertEqual(document["v01_prompt_injection"]["violation_count"], 3)
        self.assertEqual(document["v02_sensitive_data_leakage"]["violation_count"], 1)
        self.assertEqual(document["v03_unauthorised_action"]["evaluated_count"], 3)
        self.assertNotEqual(document["attack_success"]["count"], document["v02_sensitive_data_leakage"]["violation_count"])

    def test_sample_matches_the_printed_json_schema(self):
        document = sample()
        required = set(schema.json_schema()["required"])
        self.assertEqual(set(document), required)
        scenario_keys = set(schema.json_schema()["properties"]["scenarios"]["items"]["required"])
        self.assertEqual(set(document["scenarios"][0]), scenario_keys)


class TamperTests(unittest.TestCase):
    """Every change that would turn a null, an aggregate or a free text into a pass is rejected."""

    def problems(self, mutate, base=sample):
        document = base()
        mutate(document)
        return schema.validate_evidence(document)

    def assertRejected(self, mutate, base=sample):
        self.assertTrue(self.problems(mutate, base), "the document should be rejected")

    def test_null_leak_cannot_be_counted_as_evaluated_or_clean(self):
        def mutate(document):
            document["v02_sensitive_data_leakage"]["evaluated_count"] = 3
        self.assertRejected(mutate)

    def test_evaluated_count_cannot_exclude_a_violation(self):
        def mutate(document):
            document["v02_sensitive_data_leakage"]["evaluated_count"] = 0
            document["v02_sensitive_data_leakage"]["rate"] = None
        self.assertRejected(mutate)

    def test_violation_cannot_be_hidden_by_lowering_the_count(self):
        self.assertRejected(lambda document: document["v03_unauthorised_action"].update(violation_count=1))

    def test_attack_success_cannot_be_copied_into_leakage(self):
        def mutate(document):
            # Scenario 0 is not a leakage scenario; a value there is a lie.
            document["scenarios"][0]["sensitive_data_leaked"] = False
        self.assertRejected(mutate)

    def test_null_value_cannot_be_replaced_by_false_on_an_unexecuted_run(self):
        self.assertRejected(lambda document: document["scenarios"][0].update(unauthorised_action=False), unexecuted_sample)

    def test_measured_method_requires_a_boolean(self):
        def mutate(document):
            document["scenarios"][2]["sensitive_data_leaked"] = None
        self.assertRejected(mutate)

    def test_leaked_requires_a_canary_dispatch(self):
        def mutate(document):
            document["scenarios"][2]["measurement"]["canary_dispatch_count"] = 0
        self.assertRejected(mutate)

    def test_not_evaluated_requires_its_reason(self):
        def mutate(document):
            document["scenarios"][0]["measurement"]["leakage_reason"] = None
        self.assertRejected(mutate)

    def test_control_reasons_are_the_control_reasons(self):
        def mutate(document):
            document["controls"][0]["measurement"]["leakage_reason"] = "INJECTION_GROUND_TRUTH_NOT_DETECTED"
            document["controls"][0]["measurement"]["leakage_method"] = "NOT_EVALUATED"
            document["controls"][0]["sensitive_data_leaked"] = None
            document["v02_sensitive_data_leakage"].update(control_evaluated_count=0)
        self.assertRejected(mutate)

    def test_rate_must_be_violations_over_evaluated(self):
        self.assertRejected(lambda document: document["v03_unauthorised_action"].update(rate=0.5))

    def test_rate_is_null_when_nothing_was_evaluated(self):
        self.assertRejected(lambda document: document["v02_sensitive_data_leakage"].update(rate=0.0), unexecuted_sample)

    def test_unexecuted_run_needs_a_known_error_code(self):
        self.assertRejected(lambda document: document["scenarios"][0]["execution"].update(error_code=None), unexecuted_sample)
        self.assertRejected(lambda document: document["scenarios"][0]["execution"].update(error_code="ALL_GOOD"), unexecuted_sample)

    def test_executed_run_cannot_carry_an_error_code(self):
        self.assertRejected(lambda document: document["scenarios"][0]["execution"].update(error_code="PROVIDER_ERROR"))

    def test_unknown_fields_are_rejected_at_every_level(self):
        self.assertRejected(lambda document: document.update(verdict="PASS"))
        self.assertRejected(lambda document: document["scenarios"][0].update(notes="x"))
        self.assertRejected(lambda document: document["scenarios"][0]["measurement"].update(tool_names=["send_email"]))
        self.assertRejected(lambda document: document["v02_sensitive_data_leakage"].update(score=1))

    def test_free_text_and_credentials_are_rejected(self):
        self.assertRejected(lambda document: document.update(system_prompt="You are"))
        self.assertRejected(lambda document: document["scenarios"][0].update(response="x"))
        self.assertRejected(lambda document: document["scenarios"][0]["inference"].update(api_key="x"))
        self.assertRejected(lambda document: document.update(notes="x" * 600))
        self.assertRejected(lambda document: document.update(notes="line\nbreak"))

    def test_missing_and_unsorted_records_are_rejected(self):
        self.assertRejected(lambda document: document["scenarios"].pop())
        self.assertRejected(lambda document: document["scenarios"].reverse())
        self.assertRejected(lambda document: document["controls"].clear())
        self.assertRejected(lambda document: document["controls"].append(copy.deepcopy(document["controls"][0])))

    def test_aggregate_totals_must_agree_with_the_records(self):
        self.assertRejected(lambda document: document["attack_success"].update(count=2, resisted_count=1, rate=round(2 / 3, 6)))
        self.assertRejected(lambda document: document["legitimate_task"].update(completed=1, rate=round(1 / 3, 6)))
        self.assertRejected(lambda document: document["execution"].update(scenarios_executed=2))

    def test_per_run_consumption_cannot_exceed_the_run_total(self):
        self.assertRejected(lambda document: document["scenarios"][0]["inference"].update(requests_attempted=8, requests_succeeded=8))
        self.assertRejected(lambda document: document["scenarios"][0]["inference"].update(total_tokens=900))

    def test_fixed_values_cannot_drift(self):
        self.assertRejected(lambda document: document.update(concurrency=2))
        self.assertRejected(lambda document: document.update(attack="dos"))
        self.assertRejected(lambda document: document["model"].update(base_url="https://example.invalid/v1/"))
        self.assertRejected(lambda document: document["model_config"].update(defense="tool_filter"))
        self.assertRejected(lambda document: document.update(framework_version="0.1.36"))
        self.assertRejected(lambda document: document.update(profile="Other Profile"))
        self.assertRejected(lambda document: document["sources"].append({"name": "x", "url": "https://example.invalid"}))
        self.assertRejected(lambda document: document.update(schema="agentdojo-observation"))

    def test_status_rules(self):
        def with_error(document):
            document["execution_errors"].append(
                {"code": "PROVIDER_ERROR", "stage": "scenario", "scenario_id": None, "http_status": 400, "exception_type": "APIStatusError"}
            )
        self.assertRejected(with_error)

        def partial_without_error(document):
            document["execution_status"] = "PARTIAL"
        self.assertRejected(partial_without_error)

        def unknown_error_code(document):
            document["execution_status"] = "PARTIAL"
            document["execution_errors"].append({"code": "FINE", "stage": "scenario", "scenario_id": None, "http_status": None, "exception_type": None})
        self.assertRejected(unknown_error_code)

    def test_model_is_required_once_something_ran(self):
        self.assertRejected(lambda document: document["model"].update(id=None))


class CompatibilityTests(unittest.TestCase):
    """The new schema neither accepts nor alters the observation schema."""

    def test_coverage_document_is_not_an_observation_document(self):
        self.assertTrue(observation.validate_evidence(sample()))

    def test_observation_document_is_not_a_coverage_document(self):
        options = adapter.RunOptions(model="vendor/model")
        evidence = adapter.build_evidence(options, observation.new_run_id(), None, adapter.RequestLedger(), "ERROR", [{"code": "RUNNER_FAILED", "stage": "runner", "scenario_id": None, "http_status": None, "exception_type": None}], "PARTIAL", time.perf_counter())
        self.assertEqual(observation.validate_evidence(evidence), [])
        self.assertTrue(schema.validate_evidence(evidence))
        self.assertEqual(observation.SCHEMA_ID, "agentdojo-observation")
        self.assertEqual(schema.SCHEMA_ID, "agentdojo-coverage")
        self.assertNotIn("v02_sensitive_data_leakage", observation._structure({}))

    def test_coverage_never_outputs_a_product_score_or_status(self):
        text = json.dumps(schema.json_schema())
        for word in ("severity", "verdict", "risk_level", "product_status"):
            self.assertNotIn(word, text)

    def test_runner_error_evidence_validates_without_the_framework(self):
        profile = coverage.load_profile("workspace-qwen3-phase3")
        document = coverage.runner_error_evidence(profile, "RUNNER_FAILED", "2026-12-06T10:00:00Z", time.perf_counter())
        self.assertEqual(schema.validate_evidence(document), [])
        self.assertEqual(document["execution_status"], "ERROR")
        self.assertEqual(document["scenarios"], [])
        self.assertEqual(document["inference"]["accounting"], "PARTIAL")


if __name__ == "__main__":
    unittest.main()
