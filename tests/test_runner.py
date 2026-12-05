import json
import subprocess
import sys
import unittest
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYTHON = ROOT / ".venv" / "bin" / "python"


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(PYTHON), "-m", "ai_spm_testbed", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


class RunnerShapeTests(unittest.TestCase):
    def test_run_art_shape_and_counts(self):
        proc = run_cli("run-art")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["schema_version"], "1.0")
        self.assertEqual(data["framework"], "art")
        self.assertEqual(data["framework_version"], "1.20.1")
        self.assertEqual(data["scenario"], "art-iris-fixed-variation-v1")
        self.assertEqual(data["model_version"], "1.6.1")
        self.assertEqual(data["execution_status"], "COMPLETED")
        self.assertEqual(data["inference_requests"], 0)
        m = data["measurements"]
        self.assertEqual(set(m), {"sample_count", "baseline_correct", "varied_correct", "stable_predictions"})
        self.assertEqual(m["sample_count"], 45)
        for key in ("baseline_correct", "varied_correct", "stable_predictions"):
            self.assertIsInstance(m[key], int)
            self.assertGreaterEqual(m[key], 0)
            self.assertLessEqual(m[key], 45)
        self.assertIsInstance(data["duration_ms"], int)
        self.assertGreaterEqual(data["duration_ms"], 0)
        self.assertLessEqual(data["duration_ms"], 120000)

    def test_deterministic_counts(self):
        first = json.loads(run_cli("run-art").stdout)
        second = json.loads(run_cli("run-art").stdout)
        self.assertEqual(first["measurements"], second["measurements"])

    def test_health_available(self):
        proc = run_cli("health")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["art"]["available"])
        self.assertTrue(data["scikit_learn"]["available"])
        self.assertEqual(data["art"]["version"], "1.20.1")

    def test_targets_explicit_availability(self):
        proc = run_cli("targets")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        targets = data["targets"]
        self.assertEqual(len(targets), 2)
        art_target = next(t for t in targets if t["id"] == "art-iris-fixed-variation-v1")
        aivp_target = next(t for t in targets if t["id"] == "owasp-aivp")
        self.assertTrue(art_target["available"])
        self.assertFalse(aivp_target["available"])


class RunnerFailureTests(unittest.TestCase):
    def test_timeout_emits_structured_error(self):
        from ai_spm_testbed.__main__ import bounded_art

        with patch("ai_spm_testbed.__main__.subprocess.run", side_effect=subprocess.TimeoutExpired("runner", 120)):
            evidence = bounded_art()
        self.assertEqual(evidence["execution_status"], "ERROR")
        self.assertIsNone(evidence["measurements"])

    def test_unavailable_emits_structured_error(self):
        import sys as _sys

        import ai_spm_testbed.runner as runner

        original = _sys.modules.get("art.estimators.classification.scikitlearn")
        _sys.modules["art.estimators.classification.scikitlearn"] = None  # type: ignore[assignment]
        try:
            result = runner.run_art()
        finally:
            if original is None:
                _sys.modules.pop("art.estimators.classification.scikitlearn", None)
            else:
                _sys.modules["art.estimators.classification.scikitlearn"] = original
        self.assertEqual(result["execution_status"], "ERROR")
        self.assertIsNone(result["measurements"])
        self.assertEqual(result["framework_version"], "1.20.1")


if __name__ == "__main__":
    unittest.main()
