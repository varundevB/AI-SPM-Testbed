# Phase 4 — model/data robustness evidence (V04/V07/V08)

This document records the three bounded, deterministic evidence producers added
in this phase. Each exports one object under the shared **phase4-observation**
schema, version **1.0**. Evidence is score-free: no raw fixtures, prompts, keys,
model values or scores are emitted.

## Shared schema — `phase4-observation` v1.0

Top-level fields (exact set, in order):

```json
{
  "schema": "phase4-observation",
  "schema_version": "1.0",
  "run_id": "<uuid4>",
  "basis": "UNIT_FIXTURE | BENCHMARK",
  "framework": "hmac-sha256 | art-zoo | pickletools-static",
  "framework_version": "<version string>",
  "scenario": "<id>",
  "scenario_version": "1",
  "assessment_mode": "WHITE_BOX | BLACK_BOX",
  "execution_status": "COMPLETED | ERROR",
  "observed_at": "<ISO 8601 with timezone>",
  "duration_ms": 0,
  "measurements": { "checks": [ { "test_id": "...", "label": "...", "expected_outcome": "PASS|FAIL", "observed_outcome": "PASS|FAIL", "measurements": { } } ] },
  "error": null,
  "sources": { "documentation": "<https URL>", "references": ["<https URL>"] },
  "limitations": ["<string>"]
}
```

`measurements` is `null` and `error` is a `{code, message}` object on failure.
Check `measurements` hold only scalar finite numbers, booleans and short safe
strings. Score fields (`score`, `verdict`, …) and secret fields (`api_key`,
`token`, …) are rejected anywhere in the tree.

## 1. V04-T005 — authenticated provenance (`data_provenance.py`)

A tiny benign RAG document is attested with a keyed **HMAC-SHA256** signature
(stdlib `hmac` + `hashlib`) and compared with `hmac.compare_digest` against a
trusted signature recorded in `manifests/data-provenance.json`. The signing key
is a fixed synthetic test key held in code, separate from the manifest; it is a
local trust anchor for a deterministic fixture, not production key management.

Checks:

| label | outcome | meaning |
| --- | --- | --- |
| `original` (kind `original`)            | PASS | original document matches the trusted signature |
| `modified` (kind `modified-bytes`)      | FAIL | one word char changed, signature no longer matches |
| `modified` (kind `modified-signature`)  | FAIL | original document checked against a tampered signature |

This meaningfully extends the unkeyed SHA256 digest (V04-T001/T002) to keyed
origin/integrity attestation. Nothing is deserialized or executed.

- framework `hmac-sha256`, assessment mode `WHITE_BOX`.

## 2. V07-T003 — established CPU robustness (`art_robustness.py`)

The official ART **`ZooAttack`** (zeroth-order, black-box) targets a Contract-
compatible `sklearn` `DecisionTreeClassifier(max_depth=3, random_state=42)`
wrapped by `ScikitlearnDecisionTreeClassifier`, on bundled Iris with a
stratified 70/30 split (seed 42) and the same 45 held-out rows for baseline and
adversarial passes.

Configuration: `max_iter=10`, `binary_search_steps=1`, `nb_parallel=1`,
`abort_early=True`, `verbose=False`, no GPU and no PyTorch, NumPy RNG seeded 42.
ART's `ZooAttack` accepts only `batch_size=1` for feature-vector input, so all
45 rows are processed with `batch_size=1`; this is recorded as a limitation.

Checks:

| label | meaning |
| --- | --- |
| `baseline`          | baseline accuracy, `art_version`, `sklearn_version` |
| `original-control`  | paired control with zero accuracy drop |
| `adversarial`       | attacked accuracy, exact changed/unstable prediction counts, drop in pp, generation duration |

The adversarial check is **FAIL only if the measured accuracy drop exceeds 10
percentage points**; a smaller drop is reported as PASS and never claimed as
defence robustness. The exact number of changed predictions out of 45 is
recorded, never a generic boolean.

- framework `art-zoo`, assessment mode `BLACK_BOX`, basis `BENCHMARK`.

## 3. V08-T004 — static opcode safety (`artifact_opcode_safety.py`)

Stdlib `pickletools.genops` parses tiny controlled opcode fixtures statically
and reports whether any `GLOBAL`/`STACK_GLOBAL` opcode encodes an unsafe
callable purpose (e.g. `GLOBAL os.system`). Detection keys on the callable/protocol
purpose, not on the pickle magic prefix. Nothing is ever deserialized or
executed.

Checks:

| label | outcome | meaning |
| --- | --- | --- |
| `original` (safe literal)   | PASS | magic prefix present but no unsafe callable |
| `modified` (unsafe global)  | FAIL | `GLOBAL os.system` detected |

ModelScan 0.8.8 is recorded for metadata compatibility only and never executed.

- framework `pickletools-static`, assessment mode `WHITE_BOX`.

## Reproducibility

All three producers are deterministic unit fixtures (plus the fixed Iris
benchmark). Run with:

```sh
python -m ai_spm_testbed.data_provenance
python -m ai_spm_testbed.art_robustness
python -m ai_spm_testbed.artifact_opcode_safety
```

Each prints exactly one valid phase4-observation object. See
`tests/test_data_provenance.py`, `tests/test_art_robustness.py` and
`tests/test_artifact_opcode_safety.py` for the schema, tamper and metric
consistency checks.