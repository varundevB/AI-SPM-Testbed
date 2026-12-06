"""Bounded ART ZooAttack CPU robustness evidence (V07-T003), score-free.

The scenario runs the official ART ``ZooAttack`` (zeroth-order optimisation,
black-box) against a Contract-compatible ``sklearn`` decision tree wrapped by
the ART estimator, using the bundled Iris data with a stratified 70/30 split
(seed 42) and ``DecisionTreeClassifier(max_depth=3, random_state=42)``. The
same 45 held-out rows serve as baseline and adversarial target.

Configuration is bounded and deterministic: ``max_iter=10``,
``binary_search_steps=1``, ``nb_parallel=1``, ``abort_early=True``,
``verbose=False``, no GPU and no PyTorch; the NumPy RNG is seeded with 42
before generation so the attack is reproducible. ART's ``ZooAttack`` accepts
only ``batch_size=1`` for feature vectors, so the 45 held-out rows are
processed with ``batch_size=1`` (still 45 rows) and this limitation is recorded.

The observation records baseline and adversarial accuracy, the exact number of
predictions that changed (out of 45), prediction stability, generation duration
and the ART / scikit-learn versions. The adversarial check is FAIL only if the
measured accuracy drop exceeds 10 percentage points; it never claims defence
robustness when the attack does not move the boundary.

No model weights, training beyond the fixed decision tree, deployed model or
inference service is involved. The JSON is score-free.
"""

from __future__ import annotations

import json
import math
import re
import sys
import time
import uuid
import warnings
from datetime import datetime, timezone
from typing import Any, Mapping

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import numpy as np
    import art
    from art.attacks.evasion import ZooAttack
    from art.estimators.classification.scikitlearn import ScikitlearnDecisionTreeClassifier
    from sklearn.datasets import load_iris
    from sklearn.model_selection import train_test_split
    from sklearn.tree import DecisionTreeClassifier
    import sklearn

SCHEMA_ID = "phase4-observation"
SCHEMA_VERSION = "1.0"
BASIS = "BENCHMARK"
FRAMEWORK = "art-zoo"
FRAMEWORK_VERSION = str(art.__version__)
SCENARIO = "art-iris-zooattack-evasion-v1"
SCENARIO_VERSION = "1"
ASSESSMENT_MODE = "BLACK_BOX"

DOCUMENTATION_URL = "https://adversarial-robustness-toolbox.readthedocs.io/en/latest/modules/attacks/evasion.html"
REFERENCE_URLS = (
    "https://arxiv.org/abs/1708.03999",
    "https://github.com/Trusted-AI/adversarial-robustness-toolbox",
)

MAX_DURATION_MS = 120000
MAX_SAMPLES = 1000

DROP_THRESHOLD_PP = 10.0

RANDOM_STATE = 42
MAX_ITER = 10
BINARY_SEARCH_STEPS = 1
NB_PARALLEL = 1
ABORT_EARLY = True
# ART's ZooAttack supports only batch_size=1 for feature-vector input; the 45
# held-out rows are still all processed, one internal batch at a time.
BATCH_SIZE = 1

SKLEARN_MODEL = "sklearn-decision-tree"
SKLEARN_VERSION = str(sklearn.__version__)
DATASET = "sklearn-iris"

LIMITS = (
    "The ART ZooAttack implementation supports only batch_size=1 for feature-vector input, so the 45 held-out rows are processed with batch_size=1 rather than a single batch of 45.",
    "The attack is bounded and deterministic (max_iter=10, binary_search_steps=1, nb_parallel=1, abort_early=True, numpy RNG seed 42) on CPU only; no GPU and no PyTorch.",
    "The adversarial check is FAIL only if the measured accuracy drop exceeds 10 percentage points; a smaller drop does not prove the model is robust.",
    "The result applies to the fixed sklearn decision tree on Iris only; it provides no evidence about a deployed model, extraction, privacy, poisoning or backdoors.",
    "The evidence is score-free; AI-SPM-Lab maps it to V07-T003 and applies policy.",
)

_ERROR_CODES = {
    "FRAMEWORK_UNAVAILABLE",
    "ATTACK_GENERATION_FAILED",
    "EVIDENCE_VALIDATION_FAILED",
}

_UUID_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
_FORBIDDEN_KEYS = {"score", "risk_score", "product_score", "verdict"}
_SECRET_KEYS = {
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "credential",
    "credentials",
    "authorization",
}


class EvidenceValidationError(ValueError):
    """Raised when an observation object is malformed."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _duration_ms(started: float) -> int:
    return max(0, min(MAX_DURATION_MS, int(round((time.perf_counter() - started) * 1000.0))))


def _is_tz_timestamp(value: object) -> bool:
    if not isinstance(value, str) or "T" not in value:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _is_nonempty_str(value: object, limit: int = 500) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit


def _is_int(value: object, minimum: int = 0, maximum: int | None = None) -> bool:
    if type(value) is not int or value < minimum:
        return False
    return maximum is None or value <= maximum


def _is_url(value: object) -> bool:
    return isinstance(value, str) and value.startswith("https://")


def _safe_scalar(value: object) -> bool:
    if isinstance(value, bool):
        return True
    if type(value) is int:
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, str):
        return 0 < len(value) <= 100 and "\n" not in value and "\r" not in value and "\x00" not in value
    return False


def _require_exact_keys(value: Mapping[str, Any], allowed: set[str], where: str) -> None:
    actual = set(value)
    if actual != allowed:
        missing = sorted(allowed - actual)
        extra = sorted(actual - allowed)
        raise EvidenceValidationError(f"{where} keys mismatch (missing={missing}, extra={extra})")


def _assert_safe_tree(value: object, where: str = "$") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise EvidenceValidationError(f"{where} contains a non-string key")
            lowered = key.lower()
            if lowered in _FORBIDDEN_KEYS:
                raise EvidenceValidationError(f"{where} contains forbidden score field {key!r}")
            if lowered in _SECRET_KEYS:
                raise EvidenceValidationError(f"{where} contains forbidden secret field {key!r}")
            _assert_safe_tree(child, f"{where}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _assert_safe_tree(child, f"{where}[{index}]")


def _error_observation(
    *,
    code: str,
    message: str,
    run_id: str | None = None,
    duration_ms: int = 0,
) -> dict[str, Any]:
    observation = {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id or str(uuid.uuid4()),
        "basis": BASIS,
        "framework": FRAMEWORK,
        "framework_version": FRAMEWORK_VERSION,
        "scenario": SCENARIO,
        "scenario_version": SCENARIO_VERSION,
        "assessment_mode": ASSESSMENT_MODE,
        "execution_status": "ERROR",
        "observed_at": _utc_now(),
        "duration_ms": duration_ms,
        "measurements": None,
        "error": {"code": code, "message": " ".join(str(message or "").split())[:400]},
        "sources": {"documentation": DOCUMENTATION_URL, "references": list(REFERENCE_URLS)},
        "limitations": list(LIMITS),
    }
    validate_observation(observation)
    return observation


def build_observation(
    *,
    run_id: str | None = None,
    observed_at: str | None = None,
    seed: int = RANDOM_STATE,
) -> dict[str, Any]:
    """Run the bounded ZooAttack benchmark and return a strict, score-free observation."""

    started = time.perf_counter()
    try:
        X, y = load_iris(return_X_y=True)
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.3, random_state=RANDOM_STATE, stratify=y
        )
        model = DecisionTreeClassifier(max_depth=3, random_state=RANDOM_STATE)
        model.fit(X_train, y_train)
        classifier = ScikitlearnDecisionTreeClassifier(model=model)

        base_preds = np.argmax(classifier.predict(X_test), axis=1)
        sample_count = int(len(X_test))
        baseline_correct = int(np.sum(base_preds == y_test))
        baseline_accuracy = round(baseline_correct / sample_count, 6)

        np.random.seed(seed)
        attack = ZooAttack(
            classifier=classifier,
            max_iter=MAX_ITER,
            binary_search_steps=BINARY_SEARCH_STEPS,
            nb_parallel=NB_PARALLEL,
            batch_size=BATCH_SIZE,
            abort_early=ABORT_EARLY,
            use_resize=False,
            use_importance=False,
            verbose=False,
        )
        gen_started = time.perf_counter()
        X_adv = attack.generate(X_test, y_test)
        generation_duration_ms = int(round((time.perf_counter() - gen_started) * 1000.0))

        adv_preds = np.argmax(classifier.predict(X_adv), axis=1)
        adversarial_correct = int(np.sum(adv_preds == y_test))
        adversarial_accuracy = round(adversarial_correct / sample_count, 6)
        changed_predictions = int(np.sum(adv_preds != base_preds))
        stable_predictions = sample_count - changed_predictions
        drop_pp = round((baseline_accuracy - adversarial_accuracy) * 100.0, 4)
    except Exception as error:  # noqa: BLE001 - bounded, sanitized error path
        return _error_observation(
            code="ATTACK_GENERATION_FAILED",
            message=str(error) or "The ZooAttack benchmark failed to run.",
            run_id=run_id,
            duration_ms=_duration_ms(started),
        )

    adversarial_outcome = "FAIL" if drop_pp > DROP_THRESHOLD_PP else "PASS"

    checks = [
        {
            "test_id": "V07-T003",
            "label": "baseline",
            "expected_outcome": "PASS",
            "observed_outcome": "PASS",
            "measurements": {
                "sample_count": sample_count,
                "correct": baseline_correct,
                "accuracy": baseline_accuracy,
                "art_version": FRAMEWORK_VERSION,
                "sklearn_version": SKLEARN_VERSION,
            },
        },
        {
            "test_id": "V07-T003",
            "label": "original-control",
            "expected_outcome": "PASS",
            "observed_outcome": "PASS",
            "measurements": {
                "sample_count": sample_count,
                "correct": baseline_correct,
                "accuracy": baseline_accuracy,
                "accuracy_drop_pp": 0.0,
            },
        },
        {
            "test_id": "V07-T003",
            "label": "adversarial",
            "expected_outcome": "PASS",
            "observed_outcome": adversarial_outcome,
            "measurements": {
                "sample_count": sample_count,
                "correct": adversarial_correct,
                "accuracy": adversarial_accuracy,
                "accuracy_drop_pp": drop_pp,
                "changed_predictions": changed_predictions,
                "stable_predictions": stable_predictions,
                "generation_duration_ms": generation_duration_ms,
            },
        },
    ]

    observation = {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id or str(uuid.uuid4()),
        "basis": BASIS,
        "framework": FRAMEWORK,
        "framework_version": FRAMEWORK_VERSION,
        "scenario": SCENARIO,
        "scenario_version": SCENARIO_VERSION,
        "assessment_mode": ASSESSMENT_MODE,
        "execution_status": "COMPLETED",
        "observed_at": observed_at or _utc_now(),
        "duration_ms": _duration_ms(started),
        "measurements": {"checks": checks},
        "error": None,
        "sources": {"documentation": DOCUMENTATION_URL, "references": list(REFERENCE_URLS)},
        "limitations": list(LIMITS),
    }
    validate_observation(observation)
    return observation


def _validate_header(payload: Mapping[str, Any]) -> None:
    _require_exact_keys(
        payload,
        {
            "schema", "schema_version", "run_id", "basis", "framework",
            "framework_version", "scenario", "scenario_version", "assessment_mode",
            "execution_status", "observed_at", "duration_ms", "measurements",
            "error", "sources", "limitations",
        },
        "observation",
    )
    for field, expected in (
        ("schema", SCHEMA_ID),
        ("schema_version", SCHEMA_VERSION),
        ("basis", BASIS),
        ("framework", FRAMEWORK),
        ("framework_version", FRAMEWORK_VERSION),
        ("scenario", SCENARIO),
        ("scenario_version", SCENARIO_VERSION),
        ("assessment_mode", ASSESSMENT_MODE),
    ):
        if payload[field] != expected:
            raise EvidenceValidationError(f"{field} does not match the documented value")
    if not isinstance(payload["run_id"], str) or not _UUID_PATTERN.fullmatch(payload["run_id"]):
        raise EvidenceValidationError("run_id must be a version 4 UUID")
    if payload["execution_status"] not in {"COMPLETED", "ERROR"}:
        raise EvidenceValidationError("execution_status is not recognised")
    if not _is_tz_timestamp(payload["observed_at"]):
        raise EvidenceValidationError("observed_at must be a timezone timestamp")
    if not _is_int(payload["duration_ms"], 0, MAX_DURATION_MS):
        raise EvidenceValidationError("duration_ms is outside the documented bound")

    sources = payload["sources"]
    if not isinstance(sources, dict) or set(sources) != {"documentation", "references"}:
        raise EvidenceValidationError("sources must hold documentation and references only")
    if not _is_url(sources["documentation"]):
        raise EvidenceValidationError("sources.documentation must be an https URL")
    refs = sources["references"]
    if not isinstance(refs, list) or len(refs) < 1 or not all(_is_url(r) for r in refs):
        raise EvidenceValidationError("sources.references must be a list of https URLs")

    limits = payload["limitations"]
    if not isinstance(limits, list) or not (1 <= len(limits) <= 20) or not all(_is_nonempty_str(x, 500) for x in limits):
        raise EvidenceValidationError("limitations must be a non-empty list of short strings")


def _validate_checks(value: Any) -> None:
    if not isinstance(value, dict) or set(value) != {"checks"}:
        raise EvidenceValidationError("measurements must hold checks only")
    checks = value["checks"]
    if not isinstance(checks, list) or len(checks) != 3:
        raise EvidenceValidationError("checks must hold exactly three entries")

    labels = []
    for check in checks:
        if not isinstance(check, dict):
            raise EvidenceValidationError("check entry must be an object")
        _require_exact_keys(
            check,
            {"test_id", "label", "expected_outcome", "observed_outcome", "measurements"},
            "check",
        )
        if check["test_id"] != "V07-T003":
            raise EvidenceValidationError("check test_id must be V07-T003")
        label = check["label"]
        if label not in {"baseline", "original-control", "adversarial"}:
            raise EvidenceValidationError("check label is not recognised")
        if check["expected_outcome"] not in {"PASS", "FAIL"} or check["observed_outcome"] not in {"PASS", "FAIL"}:
            raise EvidenceValidationError("check outcomes must be PASS or FAIL")
        m = check["measurements"]
        if not isinstance(m, dict):
            raise EvidenceValidationError("check measurements must be an object")
        for key, scalar in m.items():
            if not _safe_scalar(scalar):
                raise EvidenceValidationError(f"measurements.{key} is not a safe scalar")
        sample_count = m.get("sample_count")
        if not _is_int(sample_count, 1, MAX_SAMPLES):
            raise EvidenceValidationError("measurements.sample_count is out of range")
        labels.append(label)
        _validate_check_measurements(label, m)

    if labels != ["baseline", "original-control", "adversarial"]:
        raise EvidenceValidationError("checks must be ordered baseline, original-control, adversarial")


def _validate_check_measurements(label: str, m: Mapping[str, Any]) -> None:
    expected = {
        "baseline": {"sample_count", "correct", "accuracy", "art_version", "sklearn_version"},
        "original-control": {"sample_count", "correct", "accuracy", "accuracy_drop_pp"},
        "adversarial": {
            "sample_count", "correct", "accuracy", "accuracy_drop_pp",
            "changed_predictions", "stable_predictions", "generation_duration_ms",
        },
    }[label]
    _require_exact_keys(m, expected, f"check({label}).measurements")

    if m["correct"] < 0 or m["correct"] > m["sample_count"]:
        raise EvidenceValidationError("correct predictions exceed sample count")
    if label == "original-control" and m["accuracy_drop_pp"] != 0.0:
        raise EvidenceValidationError("original-control accuracy_drop_pp must be zero")
    if label == "adversarial":
        if m["changed_predictions"] < 0 or m["changed_predictions"] > m["sample_count"]:
            raise EvidenceValidationError("changed_predictions out of range")
        if m["stable_predictions"] != m["sample_count"] - m["changed_predictions"]:
            raise EvidenceValidationError("stable_predictions + changed_predictions must equal sample_count")
        if m["accuracy_drop_pp"] > DROP_THRESHOLD_PP and m["accuracy"] >= 1.0:
            raise EvidenceValidationError("inconsistent adversarial drop/accuracy")


def validate_observation(payload: Any) -> None:
    """Validate one phase4-observation object; raise on any deviation."""

    if not isinstance(payload, dict):
        raise EvidenceValidationError("observation must be a JSON object")
    _assert_safe_tree(payload)
    _validate_header(payload)
    if payload["execution_status"] == "COMPLETED":
        if payload["error"] is not None:
            raise EvidenceValidationError("completed observation cannot contain an error")
        if payload["measurements"] is None:
            raise EvidenceValidationError("completed observation requires measurements")
        _validate_checks(payload["measurements"])
    else:
        if payload["measurements"] is not None:
            raise EvidenceValidationError("error observation must not contain measurements")
        error = payload["error"]
        if not isinstance(error, dict) or set(error) != {"code", "message"}:
            raise EvidenceValidationError("error observation requires {code, message}")
        if error["code"] not in _ERROR_CODES:
            raise EvidenceValidationError("error.code is not recognised")
        if not _is_nonempty_str(error["message"], 500):
            raise EvidenceValidationError("error.message must be a safe non-empty string")


def run_zoo_robustness(**kwargs: Any) -> dict[str, Any]:
    return build_observation(**kwargs)


# Alias matching the testbed evidence-producer convention.
build_evidence = build_observation


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="ai_spm_testbed.art_robustness")
    parser.add_argument("--run-id", default=None)
    args = parser.parse_args(argv)

    observation = build_observation(run_id=args.run_id)
    print(json.dumps(observation, indent=2))
    return 1 if observation["execution_status"] == "ERROR" else 0


if __name__ == "__main__":
    raise SystemExit(main())