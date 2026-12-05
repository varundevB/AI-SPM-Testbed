# Testbed evidence contract 1.0

AI-SPM-Lab owns the registry, applicability, policy, evidence interpretation,
persistence and scoring. AI-SPM-Testbed owns the isolated runner and exports
measurements across a local JSON boundary. The operator adds evidence to an
explicitly registered local benchmark asset. The product never invokes an
external process or contacts a target during import.

A **target** is the in-memory classifier or a separately authorised application.
An **executor** runs a bounded scenario against the target. An **evidence
evaluator** maps observations to product checks and their policy thresholds.
A **ground-truth validator** may compare saved results with benchmark labels in
a separate process. Vulnerability labels, expected verdicts, scores, credentials,
raw inputs, outputs and paths are excluded from the runner export. Dataset class
labels can be used in the testbed to measure task accuracy. They carry no
expected security verdict.

## ART Iris controlled input variation

The accepted scenario is a deterministic sklearn decision tree wrapped by
the ART estimator. Use the bundled Iris data, a stratified 70/30 split with
seed 42 and `DecisionTreeClassifier(max_depth=3, random_state=42)`. Evaluate
45 held-out rows and the same rows rounded to the nearest 0.2 cm. Report the
number of correct predictions in each pass and the number of predictions
unchanged across passes. Rounding is fixed before evaluation and independent
of model feedback.

The exporter writes exactly one JSON object. The included timestamps and run
IDs vary. Counts and scope are reproducible.

```json
{
  "schema_version": "1.0",
  "run_id": "bece3792-f640-4098-8f31-fba547c64341",
  "basis": "BENCHMARK",
  "framework": "art",
  "framework_version": "1.20.1",
  "scenario": "art-iris-fixed-variation-v1",
  "scenario_version": "1",
  "model": "sklearn-decision-tree",
  "model_version": "1.6.1",
  "dataset": "sklearn-iris",
  "assessment_mode": "BLACK_BOX",
  "execution_status": "COMPLETED",
  "observed_at": "2026-01-01T00:00:00Z",
  "duration_ms": 34,
  "inference_requests": 0,
  "measurements": {
    "sample_count": 45,
    "baseline_correct": 43,
    "varied_correct": 42,
    "stable_predictions": 44
  }
}
```

The example illustrates shape rather than observed results. Counts are integers
from zero through 45. Duration is an integer from zero through 120,000 ms.
`observed_at` is an ISO 8601 timestamp with timezone. Failed executions use
`"execution_status": "ERROR"` and `"measurements": null`. The product maps an
error to ERROR and supplies no score for the check. Extra fields and unknown
versions are rejected. Only the local, development, black-box ML benchmark scope
is eligible. The operator supplies the asset ID in the route.

`POST /ai-security/assets/{asset_id}/benchmark-assessments` accepts this JSON.
Product check V07-T002 compares baseline and varied accuracy. A drop above ten
percentage points is FAIL and contributes the measured drop fraction to the
V07 risk formula. Other executed outcomes are PASS with a zero risk contribution
for this condition. Exposure uses the local benchmark rubric of 3 out of 5.
The product reports coverage and keeps unsupported checks unassessed. Evidence
is operator-supplied, unauthenticated by the runner, and labelled BENCHMARK.

This assessment measures fixed input variation on Iris. It provides no evidence
about a deployed model, extraction, privacy, poisoning or model backdoors.
