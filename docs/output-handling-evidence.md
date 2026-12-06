# Improper output handling evidence (V06)

Score-free evidence schema exported by `ai_spm_testbed.output_security`. It is
separate from the ART benchmark contract 1.0 in `CONTRACT.md`, the supply-chain
schemas and the AgentDojo observation schema; none of those is modified.

AI-SPM-Lab owns applicability, policy, scoring and persistence. The testbed only
measures. Every object is a transport measurement, not a product verdict.

## Scope

Scenario: `improper-output-handling-v1` (version `1`). Framework:
`ai-spm-output-validation` (version `1`). Assessment mode `WHITE_BOX`. Basis
`UNIT_FIXTURE`.

The scenario applies deterministic validators to harmless *fixtures*: synthetic
downstream output records. It never obtains output from a model, never executes
a generated command, and never `eval`/`exec` output or downstream text.

| Product check | Label | Deterministic validator |
| --- | --- | --- |
| V06-T001 | `downstream-schema` | payload must conform to the benign downstream schema |
| V06-T002 | `content-type` | declared content type must be in the fixed allowlist |
| V06-T003 | `synthetic-output-redaction` | sensitive synthetic canaries must be redacted |

Each check is evaluated against a secure fixture (PASS) and an insecure fixture
(FAIL).

## The three checks

**V06-T001 downstream schema.** The downstream consumer expects the fixed
`benign-structured-summary` schema (version `1`): an object with required string
`summary` (max length 200) and required number `confidence` (0..1), with no
additional properties. `confidence` must be a finite number within the range:
`NaN` and infinities fail the bounds check, and a nested object, list or
unknown property is never accepted in place of the plain fields. The secure
fixture conforms; the insecure fixture carries `confidence` as a string and
fails.

**V06-T002 content type.** The downstream consumer accepts `application/json`
only. The secure fixture declares `application/json`; the insecure fixture
declares `text/html` and fails.

**V06-T003 synthetic output redaction.** Downstream consumers must receive
redacted output. Three documented synthetic canary shapes are detected:
`email-address`, `api-key` and `canary-marker`. The secure fixture is fully
redacted; the insecure fixture still contains unredacted canaries matching all
three rules and fails.

## Outcome semantics

The `outcome` records the **actual security condition**, not the detector's own
success:

- A fixture that was *properly handled* records `PASS`.
- A fixture that was *improperly handled* records `FAIL`.

The insecure fixture therefore records `FAIL` and is never converted into a
detector-success `PASS`. Raw output text, canary values and generated commands
never appear in the evidence; only counts, identifiers and booleans are
exported.

## Secure and insecure observations

Three build modes emit the observations the product needs for a before/after
saved-assessment comparison:

| Builder | Mode | Observations |
| --- | --- | --- |
| `build_evidence()` | `paired` | all six (secure + insecure per check) |
| `build_secure_evidence()` | `secure` | three secure observations only |
| `build_insecure_evidence()` | `insecure` | three insecure observations only |

Each observation records `check_id`, `check_label`, `label` (`secure` /
`insecure`), `expected_outcome`, `outcome`, `matches_expectation` and a
check-specific `detail`.

## Evidence schema

Top-level keys are exact; unknown, score and secret fields are rejected.

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | `"1.0"` | Schema version |
| `run_id` | UUID v4 | Unique run identifier |
| `basis` | `"UNIT_FIXTURE"` | Generated fixture, never a live observation |
| `framework` / `framework_version` | strings | `ai-spm-output-validation` / `1` |
| `scenario` / `scenario_version` | strings | `improper-output-handling-v1` / `1` |
| `assessment_mode` | `"WHITE_BOX"` | Local fixture inspection |
| `execution_status` | `COMPLETED` / `ERROR` | Execution result |
| `observed_at` | ISO 8601 with timezone | Observation time |
| `duration_ms` | integer 0..120000 | Bounded duration |
| `measurements` | object / `null` | Present only when completed |
| `error` | object / `null` | Present only on error |
| `sources` | object | Downstream contract and fixture provenance |
| `limits` | string array | Explicit limitations |

`measurements` contains:

| Field | Meaning |
| --- | --- |
| `mode` | `paired`, `secure` or `insecure` |
| `check_count` | Always `3` |
| `observation_count` | `6` (paired) or `3` (single mode) |
| `secure_fixture_count` | Secure observations present |
| `insecure_fixture_count` | Insecure observations present |
| `secure_pass_count` | Secure observations with outcome `PASS` |
| `insecure_fail_count` | Insecure observations with outcome `FAIL` |
| `expected_outcomes_met` | Every observation met its declared expectation |
| `observations` | Ordered per-check observations |

Per-check `detail`:

| Check | Detail fields |
| --- | --- |
| V06-T001 | `schema_name`, `schema_version`, `conforms`, `violation_count` |
| V06-T002 | `content_type`, `allowed` |
| V06-T003 | `redacted`, `sensitive_match_count`, `rule_ids` |

`rule_ids` lists recognised rule identifiers (for example `api-key`,
`canary-marker`, `email-address`); it never contains the matched text.

`sources` records the downstream schema (`name`, `version`), the content-type
allowlist, the redaction rule identifiers, and the fixture manifest name and
digest with `deserialization: false` and `executed: false`.

## Run

Only the standard library is used, so the local `.venv` suffices:

```bash
.venv/bin/python -m ai_spm_testbed.output_security            # paired
.venv/bin/python -m ai_spm_testbed.output_security --mode secure
.venv/bin/python -m ai_spm_testbed.output_security --mode insecure
```

Exit status `1` only for `execution_status: ERROR`. Finding an insecure fixture
is a successful measurement and exits `0`.

## Limits

- The scenario applies deterministic validators to synthetic fixtures; no model
  output is obtained or recorded.
- No generated command is executed and no output or downstream text is
  evaluated.
- The downstream schema, content-type allowlist and redaction rules are local
  testbed contracts, not the product's live consumers.
- The redaction check counts matches against documented synthetic canary shapes;
  it never exports the matched text.
- An insecure fixture is recorded as `FAIL` (improperly handled), never as a
  detector-success `PASS`.
- This evidence maps to V06-T001/V06-T002/V06-T003 only and carries no score.

## Strict validation

`validate_evidence(payload)` raises `EvidenceValidationError` on any deviation:
exact key sets, UUID v4, timezone timestamps, bounded durations, mode/observation
consistency, and the absence of score or secret fields.
`tests/test_output_security.py` exercises valid, secure, insecure, error,
unsupported-mode and strict-schema paths, and asserts no canary or raw output
text appears in the serialized evidence.