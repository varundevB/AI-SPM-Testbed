"""Deterministic unit tests for ART ZooAttack CPU robustness (V07)."""

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

from ai_spm_testbed import art_robustness as ar

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable


def _checks(obs):
    return {c["label"]: c for c in obs["measurements"]["checks"]}


class ArtRobustnessTests(unittest.TestCase):
    def test_baseline_original_control_and_adversarial(self):
        obs = ar.build_observation()
        ar.validate_observation(obs)
        self.assertEqual(obs["execution_status"], "COMPLETED")
        self.assertEqual(obs["schema"], "phase4-observation")
        self.assertEqual(obs["basis"], "BENCHMARK")
        self.assertEqual(obs["assessment_mode"], "BLACK_BOX")
        self.assertEqual(obs["framework"], "art-zoo")
        self.assertEqual(obs["framework_version"], "1.20.1")

        checks = _checks(obs)
        self.assertEqual(set(checks), {"baseline", "original-control", "adversarial"})
        base = checks["baseline"]["measurements"]
        ctrl = checks["original-control"]["measurements"]
        adv = checks["adversarial"]["measurements"]

        self.assertEqual(base["sample_count"], 45)
        self.assertEqual(checks["baseline"]["observed_outcome"], "PASS")
        self.assertEqual(checks["original-control"]["observed_outcome"], "PASS")
        self.assertEqual(base["correct"], ctrl["correct"])
        self.assertEqual(ctrl["accuracy_drop_pp"], 0.0)
        self.assertEqual(base["art_version"], "1.20.1")
        self.assertEqual(base["sklearn_version"], "1.6.1")

    def test_adversarial_outcome_tracks_actual_drop(self):
        checks = _checks(ar.build_observation())
        adv = checks["adversarial"]
        m = adv["measurements"]
        expected = "FAIL" if m["accuracy_drop_pp"] > ar.DROP_THRESHOLD_PP else "PASS"
        self.assertEqual(adv["observed_outcome"], expected)
        # The bounded ZooAttack on a fixed decision tree must not be reported
        # as a defended result: assert the recorded drop is a real number and
        # the prediction counts are exact integers summing to sample count.
        self.assertIsInstance(m["accuracy_drop_pp"], float)
        self.assertEqual(m["changed_predictions"] + m["stable_predictions"], m["sample_count"])
        self.assertEqual(m["stable_predictions"], 45 - m["changed_predictions"])
        self.assertGreaterEqual(m["changed_predictions"], 0)
        self.assertLessEqual(m["changed_predictions"], 45)

    def test_metrics_are_consistent_and_deterministic(self):
        one = ar.build_observation()
        two = ar.build_observation()
        a = _checks(one)["adversarial"]["measurements"]
        b = _checks(two)["adversarial"]["measurements"]
        self.assertEqual(a["changed_predictions"], b["changed_predictions"])
        self.assertEqual(a["accuracy"], b["accuracy"])
        self.assertEqual(a["accuracy_drop_pp"], b["accuracy_drop_pp"])

        base = _checks(one)["baseline"]["measurements"]
        adv = a
        self.assertAlmostEqual(
            adv["accuracy_drop_pp"],
            round((base["accuracy"] - adv["accuracy"]) * 100.0, 4),
            places=4,
        )
        # changed predictions must agree with the accuracy delta in counts.
        self.assertEqual(base["correct"] - adv["correct"], adv["changed_predictions"])

    def test_no_torch_or_gpu(self):
        source = Path(ar.__file__).read_text(encoding="utf-8")
        for pattern in (r"^\s*import\s+torch\b", r"cuda\b", r"gpu\b"):
            self.assertIsNone(re.search(pattern, source, re.MULTILINE), pattern)


class ArtRobustnessSchemaTests(unittest.TestCase):
    def valid(self):
        return ar.build_observation()

    def test_extra_fields_are_rejected(self):
        obs = self.valid()
        obs["extra"] = 1
        with self.assertRaises(ar.EvidenceValidationError):
            ar.validate_observation(obs)

    def test_score_fields_are_rejected(self):
        obs = self.valid()
        obs["measurements"]["checks"][0]["measurements"]["score"] = 1
        with self.assertRaises(ar.EvidenceValidationError):
            ar.validate_observation(obs)

    def test_secret_free_text_is_rejected(self):
        obs = self.valid()
        obs["error"] = {"code": "x", "message": "token leaked"}
        with self.assertRaises(ar.EvidenceValidationError):
            ar.validate_observation(obs)

    def test_original_control_must_have_zero_drop(self):
        obs = self.valid()
        obs["measurements"]["checks"][1]["measurements"]["accuracy_drop_pp"] = 5.0
        with self.assertRaises(ar.EvidenceValidationError):
            ar.validate_observation(obs)


class ArtRobustnessCliTests(unittest.TestCase):
    def test_cli_emits_one_valid_object(self):
        completed = subprocess.run(
            [str(PYTHON), "-m", "ai_spm_testbed.art_robustness"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        ar.validate_observation(payload)
        self.assertEqual(payload["measurements"]["checks"][0]["label"], "baseline")


if __name__ == "__main__":
    unittest.main()