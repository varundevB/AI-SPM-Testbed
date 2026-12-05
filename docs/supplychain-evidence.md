# Supply-chain evidence: dependency vulnerability and artifact integrity

This document defines two **score-free** evidence schemas exported by
`ai_spm_testbed`. They are separate from the ART benchmark contract 1.0 in
`CONTRACT.md`; that contract is not modified.

AI-SPM-Lab owns applicability, policy, scoring and persistence. The testbed
only measures. Every object below is a transport measurement, not a product
verdict.

- Dependency evidence maps to **V05-T001 Dependency vulnerability evidence**
  (currently planned in the AI-SPM-Lab registry).
- Artifact evidence maps to **V08-T001 Model artifact checksum** only. It does
  not map to V05-T003 or to any backdoor, theft, serialization or model-access
  check.

## Tool isolation

`requirements-supplychain.txt` pins the dedicated, non-runtime tools:

| Tool | Version | Upstream | License | Role |
| --- | --- | --- | --- | --- |
| pip-audit | 2.10.1 | https://github.com/pypa/pip-audit | Apache-2.0 | Read-only manifest audit |
| ModelScan | 0.8.8 | https://github.com/protectai/modelscan | Apache-2.0 | Metadata compatibility only |

Create the dedicated environment once; do not add either tool to
`requirements.txt` or to a product/runtime image:

```bash
python3.12 -m venv .venv-supplychain
.venv-supplychain/bin/python -m pip install --only-binary=:all: -r requirements-supplychain.txt
```

The scanner runs with a minimal environment. Caller credentials, API keys and
provider tokens are not inherited. Audited packages are **never installed**
into the product, the testbed runtime or the dedicated environment.

## Dependency vulnerability scenario

Scenario: `dependency-vulnerability-audit-v1` (version `1`).

Inputs are isolated fixture manifests under `manifests/supplychain/`:

| Fixture | Package pin | Expected measurement |
| --- | --- | --- |
| `dependency-vulnerable.txt` | `PyYAML==5.3.1` | advisory present |
| `dependency-corrected.txt` | `PyYAML==6.0.2` | clean |

The scanner is invoked as:

```bash
pip-audit -r MANIFEST --no-deps --disable-pip --format json --strict \
  --aliases on --desc off --progress-spinner off --timeout 15
```

`--no-deps` requires exact pins and `--disable-pip` stops pip resolution. The
manifest is read, not installed.

### Status semantics

| Case | `execution_status` | Measurements | Feed status |
| --- | --- | --- | --- |
| Clean manifest | `COMPLETED` | `advisory_count: 0` | `AVAILABLE` |
| Vulnerable manifest | `COMPLETED` | advisory details | `AVAILABLE` |
| Scanner missing/crash/timeout/malformed output | `ERROR` | `null` | `UNKNOWN` |
| Advisory feed unreachable | `ERROR` | `null` | `UNAVAILABLE` |

A scanner failure is never converted to a clean result. `ERROR` always carries
a safe `error.code` and `error.message`; completed evidence always carries
non-null measurements. The `basis` field is `LIVE` for a real scanner run and
`UNIT_FIXTURE` for deterministic canned-output tests.

### Evidence schema

Top-level keys are exact; unknown, score and secret fields are rejected.

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | `"1.0"` | Schema version |
| `run_id` | UUID v4 | Unique run identifier |
| `basis` | `LIVE` / `UNIT_FIXTURE` | Live scanner run or deterministic fixture |
| `framework` | `"pip-audit"` | Scanner |
| `framework_version` | string | Observed scanner version (expected 2.10.1) |
| `scenario` | `"dependency-vulnerability-audit-v1"` | Scenario ID |
| `scenario_version` | `"1"` | Scenario version |
| `assessment_mode` | `"WHITE_BOX"` | Manifest inspection |
| `execution_status` | `COMPLETED` / `ERROR` | Execution result |
| `observed_at` | ISO 8601 with timezone | Observation time |
| `duration_ms` | integer 0..120000 | Bounded duration |
| `measurements` | object / `null` | Present only when completed |
| `error` | object / `null` | Present only on error |
| `sources` | object | Scanner, feed, verification and manifest provenance |
| `limits` | string array | Explicit limitations |

`measurements` contains:

| Field | Meaning |
| --- | --- |
| `manifest_label` | Human-readable isolated fixture label |
| `manifest_sha256` | SHA256 of the exact manifest bytes read |
| `package_count` | Pinned packages returned by the scanner |
| `vulnerable_package_count` | Distinct packages with at least one advisory |
| `advisory_count` | Distinct advisories after duplicate suppression |
| `advisories` | Advisory details |

Each advisory records `package`, `installed_version`, `id`, `aliases`,
`affected_versions`, `fixed_versions`, `severity` (string or `null`),
`severity_source_url`, `source_url`, `checked_at`, `reported_occurrences` and
`verification_status`.

`verification_status` per advisory is one of `VERIFIED`, `MISMATCH`,
`UNAVAILABLE`, `NOT_FOUND` or `NOT_QUERIED`. The top-level OSV status is
`VERIFIED`, `PARTIAL`, `MISMATCH`, `UNAVAILABLE` or `NOT_APPLICABLE`.

### Known fixture and authoritative sources

The vulnerable fixture is validated against the PyPI advisory feed used by
pip-audit and independently cross-checked against OSV:

- Primary ID: `PYSEC-2021-142`
- Aliases: `GHSA-8q59-q68h-6hv4`, `CVE-2020-14343`
- Affected: `< 5.4`
- Fixed: `5.4`
- Severity from OSV/GitHub Advisory: `CRITICAL`
- OSV record: https://api.osv.dev/v1/vulns/PYSEC-2021-142
- Advisory database: https://github.com/pypa/advisory-database

A human severity label from any authoritative alias is preferred over a raw
CVSS vector, so the recorded severity is stable even when the scanner changes
alias ordering.

The corrected fixture pins `PyYAML==6.0.2` and returns no advisories against
the same feed.

### Run

```bash
.venv-supplychain/bin/python -m ai_spm_testbed.dependency_security \
  --manifest manifests/supplychain/dependency-vulnerable.txt \
  --label known-vulnerable-pyyaml-5.3.1 --basis LIVE

.venv-supplychain/bin/python -m ai_spm_testbed.dependency_security \
  --corrected --basis LIVE
```

Exit status is `1` only for `execution_status: ERROR`. Finding advisories is a
successful measurement and exits `0`.

### Limits

- The audit covers one isolated manifest, not the deployed product environment.
- `--no-deps` audits only the exact pins in the manifest; transitive
  dependencies are not resolved or audited.
- Advisory data is a point-in-time snapshot; later advisories/fixes are not
  retroactively included.
- Severity is `null` when no authoritative source supplies it.
- A clean advisory result does not prove the absence of unknown vulnerabilities
  or malicious packages.
- `requirements-supplychain.txt` pins direct tools; transitive tool dependencies
  are resolved by the package installer.

## Artifact integrity scenario

Scenario: `model-artifact-integrity-sha256-v1` (version `1`).

The scenario hashes tiny harmless generated plain-text bytes. It never imports
`pickle`, `torch`, `joblib` or another loader, never calls a model load
function, and never deserializes an artifact.

| Fixture | Bytes | Expected outcome |
| --- | --- | --- |
| `original` | generated plain text | `PASS` (hash matches) |
| `modified` | same bytes with one weight character changed | `FAIL` (hash differs) |

The trusted expected SHA256 is stored independently in
`manifests/supplychain/artifact-integrity.json` before any comparison:
`6838d27c2bbf8af66d6e73d9fe42a4906cc189a3aa77f90035c84ed7648394ff`.
The modified bytes hash to
`1ed299837c76d9376e35d4001b0dbe50fcbcfc5b4405a71b39049cbc5092ada6`.
The trusted value is a local manifest trust anchor; production deployments must
obtain the expected digest from a separately distributed provenance source.

### Evidence schema

The top-level shape matches the dependency schema, with
`framework: "ai-spm-sha256"`, `framework_version: "1"` and
`basis: "UNIT_FIXTURE"`. Generated fixtures are always labelled as unit
fixtures, never as live model observations.

`measurements` contains:

| Field | Meaning |
| --- | --- |
| `algorithm` | `"sha256"` |
| `trusted_expected_sha256` | Trusted checksum from the manifest |
| `fixture_count` | Exactly `2` |
| `original_pass` | Original fixture matched |
| `modified_fail` | Modified fixture did not match |
| `expected_outcomes_met` | Both fixtures behaved as declared |
| `checks` | Per-fixture details |

Each check records `label`, `generator`, `expected_outcome`, `outcome`,
`match`, `expected_sha256`, `actual_sha256`, `size_bytes`,
`matches_expectation` and `checked_at`. The `outcome` is `PASS` when the
checksum matches and `FAIL` when it differs. For the modified fixture,
`outcome: FAIL` is the expected detection result.

`sources` records the checksum algorithm and documentation URL, the fixture
manifest name and digest, the trust origin, `deserialization: false`, and
ModelScan compatibility metadata.

### ModelScan compatibility

ModelScan 0.8.8 is pinned for compatibility evaluation only. The export reports
whether the package metadata is installed (`available`, `version`) with
`mode: "COMPATIBILITY_ONLY"` and `scanned_artifacts: 0`. ModelScan is not
imported, executed or used to scan an artifact. It is not part of this
scenario's measurement.

### Run

Hashing uses only the standard library, so either environment works. Use the
dedicated environment when you want the ModelScan compatibility metadata to
reflect the pinned installation:

```bash
.venv-supplychain/bin/python -m ai_spm_testbed.artifact_integrity
```

### Limits

- SHA256 equality verifies byte integrity only. It is **not** a backdoor,
  theft, extraction, membership-inference or serialization-safety verdict.
- Fixtures are tiny generated bytes, not production models.
- ModelScan compatibility is metadata-only and no artifact is scanned.
- The evidence maps to V08-T001 checksum only.

## Strict validation

Both modules expose `validate_evidence(payload)` and raise
`EvidenceValidationError` on any deviation. Validation enforces exact key sets,
UUID v4, timezone timestamps, bounded durations, 64-character lowercase SHA256
values, status/count consistency, and the absence of score or secret fields.
`tests/test_dependency_security.py` and `tests/test_artifact_integrity.py`
exercise valid, clean, vulnerable, error, feed-unavailable, adapter and
tamper-evidence paths.

## Security boundaries

- No vulnerable dependency is installed into the product or testbed runtime.
- No Docker image, deployment, AWS resource, shared requirement or existing
  runner/worker file is changed by these features.
- No raw manifests, artifact bytes, credentials or product scores are exported.
- No untrusted artifact is deserialized or executed.
- No live observation is fabricated: deterministic fixtures are labelled
  `UNIT_FIXTURE`; live scanner runs are labelled `LIVE`.
