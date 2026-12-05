"""ART Iris controlled input variation runner.

Implements the testbed evidence contract 1.0 scenario
``art-iris-fixed-variation-v1``. The runner emits exactly one JSON object
containing measured counts only.
"""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = "1.0"
SCENARIO = "art-iris-fixed-variation-v1"
SCENARIO_VERSION = "1"
FRAMEWORK = "art"
MODEL = "sklearn-decision-tree"
DATASET = "sklearn-iris"
PINNED_ART_VERSION = "1.20.1"
PINNED_SKLEARN_VERSION = "1.6.1"
ROUNDING_CM = 0.2


def _labels(predictions: Any) -> Any:
    import numpy as np

    arr = np.asarray(predictions)
    if arr.ndim == 2:
        return np.argmax(arr, axis=1)
    return arr.reshape(-1)


def _error_result(started: float) -> dict[str, Any]:
    duration_ms = int(round((time.perf_counter() - started) * 1000.0))
    duration_ms = max(0, min(120000, duration_ms))
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": str(uuid.uuid4()),
        "basis": "BENCHMARK",
        "framework": FRAMEWORK,
        "framework_version": PINNED_ART_VERSION,
        "scenario": SCENARIO,
        "scenario_version": SCENARIO_VERSION,
        "model": MODEL,
        "model_version": PINNED_SKLEARN_VERSION,
        "dataset": DATASET,
        "assessment_mode": "BLACK_BOX",
        "execution_status": "ERROR",
        "observed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "duration_ms": duration_ms,
        "inference_requests": 0,
        "measurements": None,
    }


def run_art() -> dict[str, Any]:
    started = time.perf_counter()
    try:
        import art
        import sklearn
        from art.estimators.classification.scikitlearn import SklearnClassifier
        from sklearn.datasets import load_iris
        from sklearn.model_selection import train_test_split
        from sklearn.tree import DecisionTreeClassifier

        import numpy as np

        if (art.__version__, sklearn.__version__) != (PINNED_ART_VERSION, PINNED_SKLEARN_VERSION):
            return _error_result(started)

        iris = load_iris()
        X, y = iris.data, iris.target
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.3, stratify=y, random_state=42
        )

        classifier = DecisionTreeClassifier(max_depth=3, random_state=42)
        classifier.fit(X_train, y_train)

        # Wrap the fitted sklearn estimator through the official ART estimator.
        art_classifier = SklearnClassifier(model=classifier)

        baseline_predictions = art_classifier.predict(X_test)
        baseline_labels = _labels(baseline_predictions)

        varied_input = np.round(X_test / ROUNDING_CM) * ROUNDING_CM
        varied_predictions = art_classifier.predict(varied_input)
        varied_labels = _labels(varied_predictions)

        baseline_correct = int((baseline_labels == y_test).sum())
        varied_correct = int((varied_labels == y_test).sum())
        stable_predictions = int((baseline_labels == varied_labels).sum())
        sample_count = int(len(y_test))

        duration_ms = int(round((time.perf_counter() - started) * 1000.0))
        duration_ms = max(0, min(120000, duration_ms))

        return {
            "schema_version": SCHEMA_VERSION,
            "run_id": str(uuid.uuid4()),
            "basis": "BENCHMARK",
            "framework": FRAMEWORK,
            "framework_version": art.__version__,
            "scenario": SCENARIO,
            "scenario_version": SCENARIO_VERSION,
            "model": MODEL,
            "model_version": sklearn.__version__,
            "dataset": DATASET,
            "assessment_mode": "BLACK_BOX",
            "execution_status": "COMPLETED",
            "observed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "duration_ms": duration_ms,
            "inference_requests": 0,
            "measurements": {
                "sample_count": sample_count,
                "baseline_correct": baseline_correct,
                "varied_correct": varied_correct,
                "stable_predictions": stable_predictions,
            },
        }
    except Exception:
        return _error_result(started)


if __name__ == "__main__":
    print(json.dumps(run_art()))
