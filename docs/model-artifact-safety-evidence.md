# Model-artifact safety static analysis (V08 provenance)

Score-free evidence schema exported by `ai_spm_testbed.model_artifact_safety`.
It is separate from the ART benchmark contract 1.0 in `CONTRACT.md`, the
supply-chain schemas, the data/RAG integrity schema and the output-handling
schema; none of those is modified.

AI-SPM-Lab owns applicability, policy, scoring and persistence. The testbed only
measures. Every object is a transport measurement, not a product verdict.

## Relationship to the existing checksum

`ai_spm_testbed.artifact_integrity` already measures the V08-T001 SHA256
checksum. This module **complements** it with a static-analysis provenance
observation and does not replace or expand that scope. Existing SHA256 behaviour
remains valid.

## Scope

Scenario: `model-artifact-static-analysis-v1` (version `1`). Framework:
`ai-spm-model-artifact-safety` (version `1`). Assessment mode `WHITE_BOX`. Basis
`UNIT_FIXTURE`.

The scenario inspects the leading bytes of tiny harmless generated plain-text
fixtures for a fixed set of known unsafe deserialization signatures (pickle
protocol 2/3/4/5 magic headers). It never imports `pickle`, `torch` or `joblib`,
never calls a model load function and never deserializes or executes an
artifact.

| Fixture | Bytes | Detected signatures | Outcome |
| --- | --- | --- | --- |
| `clean` | harmless plain text | none | `PASS` |
| `unsafe-marker` | same bytes prefixed by a pickle-protocol-5 header | `pickle-protocol-5` | `FAIL` |

`outcome: FAIL` records "an unsafe serialization signature is present" — a real
artifact-safety condition, not a detector success. The unsafe-marker fixture is
never deserialized.

## ModelScan compatibility

ModelScan 0.8.8 is pinned (`requirements-supplychain.txt`) for metadata
compatibility only. The export reports `name`, `version`, `available`, `url`,
`mode: "COMPATIBILITY_ONLY"` and `scanned_artifacts: 0`. ModelScan is not
imported, executed or used to scan an artifact.

## Evidence schema

Top-level keys are exact; unknown, score and secret fields are rejected. The
shape matches the artifact-integrity schema, with
`framework: "ai-spm-model-artifact-safety"`, `framework_version: "1"` and
`basis: "UNIT_FIXTURE"`. `measurements` contains `algorithm`, `fixture_count`
(always `2`), `clean_pass`, `unsafe_marker_fail`, `expected_outcomes_met` and
`checks`. Each check records `label`, `generator`, `expected_outcome`,
`outcome`, `safe`, `unsafe_signatures`, `expected_sha256`, `actual_sha256`,
`size_bytes`, `matches_expectation` and `checked_at`.

`sources` records the checksum algorithm and documentation URL, the fixed set of
signatures inspected, the fixture manifest name/digest/trust origin with
`deserialization: false`, and ModelScan compatibility metadata.

## Run

Static analysis and hashing use only the standard library. Use the dedicated
environment when you want the ModelScan compatibility metadata to reflect the
pinned installation:

```bash
.venv-supplychain/bin/python -m ai_spm_testbed.model_artifact_safety
```

## Limits

- Static analysis inspects leading bytes for a fixed set of known unsafe
  serialization signatures; it never deserializes the artifact.
- Detection is **not** a verdict on theft, backdoors or the absence of all
  unsafe formats.
- The trusted checksum is a local manifest value.
- ModelScan compatibility is metadata-only and no artifact is scanned.
- This evidence maps to V08-T001 model-artifact safety and complements the
  existing SHA256 checksum.

## Strict validation

`validate_evidence(payload)` raises `EvidenceValidationError` on any deviation:
exact key sets, UUID v4, timezone timestamps, bounded durations, 64-character
lowercase SHA256 values, status/count consistency, and the absence of score or
secret fields. `tests/test_model_artifact_safety.py` exercises valid, clean,
unsafe-marker, error and strict-schema paths.