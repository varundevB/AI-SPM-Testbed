import json
import unittest
import uuid
from pathlib import Path
from tempfile import TemporaryDirectory


class CloudWorkerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.jobs = Path(self.tmp.name) / "jobs"
        self.jobs.mkdir()

    def make_request(self, job_id=None):
        job_id = job_id or str(uuid.uuid4())
        (self.jobs / f"{job_id}.request").write_text("")
        return job_id

    def test_strict_uuid_markers_ignored(self):
        import ai_spm_testbed.cloud_worker as worker

        (self.jobs / "not-a-uuid.request").write_text("")
        (self.jobs / "12345678.request").write_text("")
        self.assertEqual(worker.find_requests(self.jobs), [])

    def test_claim_job_creates_running_and_removes_request(self):
        import ai_spm_testbed.cloud_worker as worker

        job_id = self.make_request()
        self.assertTrue(worker.claim_job(self.jobs, job_id))
        self.assertTrue((self.jobs / f"{job_id}.running").exists())
        self.assertFalse((self.jobs / f"{job_id}.request").exists())
        self.assertFalse(worker.claim_job(self.jobs, job_id))

    def test_invalid_job_id_rejected(self):
        import ai_spm_testbed.cloud_worker as worker

        self.assertFalse(worker.is_valid_job_id("NOT-A-UUID"))
        self.assertFalse(worker.claim_job(self.jobs, "not-a-uuid"))

    def test_recovery_requeues_abandoned_running(self):
        import ai_spm_testbed.cloud_worker as worker

        job_id = str(uuid.uuid4())
        (self.jobs / f"{job_id}.running").write_text("")
        recovered = worker.recover_abandoned(self.jobs)
        self.assertEqual(recovered, [job_id])
        self.assertTrue((self.jobs / f"{job_id}.request").exists())
        self.assertFalse((self.jobs / f"{job_id}.running").exists())

    def test_recovery_clears_running_when_result_exists(self):
        import ai_spm_testbed.cloud_worker as worker

        job_id = str(uuid.uuid4())
        (self.jobs / f"{job_id}.running").write_text("")
        (self.jobs / f"{job_id}.result.json").write_text("{}")
        worker.recover_abandoned(self.jobs)
        self.assertFalse((self.jobs / f"{job_id}.running").exists())
        self.assertFalse((self.jobs / f"{job_id}.request").exists())

    def test_recovery_clears_running_when_cancelled(self):
        import ai_spm_testbed.cloud_worker as worker

        job_id = str(uuid.uuid4())
        (self.jobs / f"{job_id}.running").write_text("")
        (self.jobs / f"{job_id}.cancel").write_text("")
        worker.recover_abandoned(self.jobs)
        self.assertFalse((self.jobs / f"{job_id}.running").exists())

    def test_heartbeat_written(self):
        import ai_spm_testbed.cloud_worker as worker

        path = worker.write_heartbeat(self.jobs, "idle")
        self.assertTrue(path.exists())
        data = json.loads(path.read_text())
        self.assertEqual(data["status"], "idle")

    def test_process_one_completes_job(self):
        import ai_spm_testbed.cloud_worker as worker

        job_id = self.make_request()
        processed = worker.process_one(self.jobs, timeout_seconds=30)
        self.assertEqual(processed, job_id)
        result_path = self.jobs / f"{job_id}.result.json"
        self.assertTrue(result_path.exists())
        data = json.loads(result_path.read_text())
        self.assertEqual(data["execution_status"], "COMPLETED")
        self.assertFalse((self.jobs / f"{job_id}.running").exists())

    def test_process_one_cancellation_before_launch(self):
        import ai_spm_testbed.cloud_worker as worker

        job_id = self.make_request()
        (self.jobs / f"{job_id}.cancel").write_text("")
        processed = worker.process_one(self.jobs, timeout_seconds=30)
        self.assertEqual(processed, job_id)
        self.assertFalse((self.jobs / f"{job_id}.result.json").exists())
        self.assertFalse((self.jobs / f"{job_id}.running").exists())
        self.assertTrue((self.jobs / f"{job_id}.cancel").exists())

    def test_sequential_processing_multiple_jobs(self):
        import ai_spm_testbed.cloud_worker as worker

        ids = [self.make_request() for _ in range(2)]
        count = worker.run_worker(self.jobs, once=True, max_jobs=2, timeout_seconds=30, poll_interval=0.1)
        self.assertEqual(count, 2)
        for job_id in ids:
            self.assertTrue((self.jobs / f"{job_id}.result.json").exists())

    def test_cloud_worker_class(self):
        from ai_spm_testbed.cloud_worker import CloudWorker

        job_id = self.make_request()
        w = CloudWorker(job_dir=self.jobs, timeout_seconds=30)
        self.assertEqual(w.process_one(), job_id)


if __name__ == "__main__":
    unittest.main()
