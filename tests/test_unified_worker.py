"""Unit tests for the separate unified cloud assessment spool."""

import json
import tempfile
import unittest
from unittest import mock
from pathlib import Path
from uuid import uuid4

from ai_spm_testbed import unified_worker as worker


def specification(job_id, mode="static", tasks=None):
    return {
        "job_id": str(job_id), "asset_id": str(uuid4()), "tasks": tasks or ["artifact-integrity"],
        "execution": mode, "model": None, "profile": "quick",
        "classification": {"system_type": "ml_model", "scope": "benchmark_local"},
        "timeout_seconds": 60, "max_requests": 10, "max_total_tokens": 10000, "scenarios": 1,
    }


class UnifiedWorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.spool = Path(self.temp.name)

    def request(self, mode="static", tasks=None):
        job_id = uuid4()
        spec = specification(job_id, mode, tasks)
        (self.spool / f"{job_id}.unified-spec.json").write_text(json.dumps(spec))
        (self.spool / f"{job_id}.unified.request").touch()
        return job_id, spec

    def test_validates_profile_and_rejects_arbitrary_configuration(self):
        job_id, spec = self.request()
        self.assertIs(worker.validate_spec(spec, self.spool), spec)
        for mutation in (
            lambda value: value.update(tasks=["shell-command"]),
            lambda value: value.update(max_requests=21),
            lambda value: value.update(job_id=str(uuid4())),
            lambda value: value.update(tasks=["agentdojo"], model="approved/model"),
            lambda value: value.pop("classification"),
        ):
            changed = dict(spec)
            mutation(changed)
            (self.spool / f"{job_id}.unified-spec.json").write_text(json.dumps(changed))
            with self.subTest(mutation=str(mutation), changed=changed):
                with self.assertRaises(ValueError):
                    worker.validate_spec(changed, self.spool)

    def test_non_v4_inventory_asset_identifier_is_allowed(self):
        job_id, spec = self.request()
        spec["asset_id"] = "42a82150-0cf5-520d-82e6-5ca5b6c2a83f"
        (self.spool / f"{job_id}.unified-spec.json").write_text(json.dumps(spec))
        self.assertIs(worker.validate_spec(spec, self.spool), spec)

    def test_static_fixture_executes_to_result_without_secret_or_network_requirement(self):
        job_id, _ = self.request()
        self.assertEqual(worker.process_one(self.spool, "static"), str(job_id))
        result = json.loads((self.spool / f"{job_id}.unified.result.json").read_text())
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["evidence"][0]["scenario"], "model-artifact-integrity-sha256-v1")
        self.assertTrue((self.spool / ".unified-static-ready").exists())
        self.assertFalse((self.spool / f"{job_id}.unified.running").exists())
        self.assertNotIn("secret", json.dumps(result).lower())

    def test_phase3_static_bundle_contains_all_actual_observations(self):
        job_id, _ = self.request(tasks=["output-security", "data-integrity", "model-artifact-safety"])
        self.assertEqual(worker.process_one(self.spool, "static"), str(job_id))
        result = json.loads((self.spool / f"{job_id}.unified.result.json").read_text())
        self.assertEqual(result["status"], "COMPLETED")
        kinds = [item["scenario"] for item in result["evidence"]]
        self.assertEqual(kinds, ["improper-output-handling-v1", "data-rag-integrity-sha256-v1", "model-artifact-static-analysis-v1"])
        output = result["evidence"][0]["measurements"]
        self.assertEqual(output["secure_pass_count"], 3)
        self.assertEqual(output["insecure_fail_count"], 3)

    def test_worker_does_not_claim_other_execution_mode(self):
        _, _ = self.request("inference", ["dependency-security"])
        self.assertIsNone(worker.process_one(self.spool, "static"))
        self.assertEqual(len(list(self.spool.glob("*.unified.request"))), 1)

    def test_preclaimed_cancel_does_not_start_task(self):
        job_id, _ = self.request()
        (self.spool / f"{job_id}.cancel").touch()
        self.assertIsNone(worker.process_one(self.spool, "static"))
        self.assertFalse((self.spool / f"{job_id}.unified.result.json").exists())
        self.assertFalse((self.spool / f"{job_id}.unified.running").exists())

    def test_abandoned_running_job_is_requeued(self):
        job_id, _ = self.request()
        (self.spool / f"{job_id}.unified.running").touch()
        (self.spool / f"{job_id}.unified.request").unlink()
        self.assertEqual(worker.process_one(self.spool, "static"), str(job_id))
        self.assertTrue((self.spool / f"{job_id}.unified.result.json").exists())

    def test_running_child_observes_cancellation(self):
        job_id, spec = self.request()
        (self.spool / f"{job_id}.cancel").touch()
        process = mock.Mock()
        process.poll.return_value = None
        with mock.patch.object(worker.subprocess, "Popen", return_value=process), \
                mock.patch.object(worker, "_terminate_process") as terminate:
            self.assertIsNone(worker.run_child(spec, self.spool, "static"))
        terminate.assert_called_once_with(process)

    def test_running_child_has_a_hard_timeout(self):
        job_id, spec = self.request()
        spec["timeout_seconds"] = 1
        process = mock.Mock()
        process.poll.return_value = None
        with mock.patch.object(worker.subprocess, "Popen", return_value=process), \
                mock.patch.object(worker, "_terminate_process"):
            error = worker.run_child(spec, self.spool, "static")
        self.assertEqual(error["code"], "TIMEOUT")

    def test_standard_expands_observation_and_deep_uses_category_profile(self):
        base = specification(uuid4(), "inference", ["agentdojo"])
        base["model"] = "approved/model"
        standard = base | {"profile": "standard", "scenarios": 2, "timeout_seconds": 120, "max_requests": 50, "max_total_tokens": 50000}
        with mock.patch.object(worker, "run_bounded", return_value={"schema": "agentdojo-observation"}) as observation:
            worker.execute_spec(standard)
        options = observation.call_args.args[0]
        self.assertEqual(options.user_tasks, ("user_task_0", "user_task_1"))
        deep = base | {"profile": "deep", "scenarios": 4, "timeout_seconds": 120, "max_requests": 120, "max_total_tokens": 200000}
        from ai_spm_testbed import agentdojo_coverage_runner
        with mock.patch.object(agentdojo_coverage_runner, "run_bounded", return_value={"schema": "agentdojo-coverage"}) as coverage:
            worker.execute_spec(deep)
        coverage.assert_called_once_with("workspace-qwen3-phase3")

    def test_main_loop_continues_after_a_processed_job(self):
        with mock.patch.object(worker, "process_one", side_effect=[str(uuid4()), None, KeyboardInterrupt]) as process, \
                mock.patch.object(worker.time, "sleep"):
            with self.assertRaises(KeyboardInterrupt):
                worker.main(["run", "--jobs-dir", str(self.spool)])
        self.assertEqual(process.call_count, 3)

    def test_non_art_marker_is_ignored(self):
        (self.spool / f"{uuid4()}.request").touch()
        self.assertIsNone(worker.process_one(self.spool, "static"))


if __name__ == "__main__":
    unittest.main()
