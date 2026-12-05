# AI-SPM Testbed

Isolated, local benchmark runner for the AI-SPM evidence contract. It does not
contact targets, expose network listeners, or include attack routines.

## Scope

- Python 3.12 only.
- CPU-only native wheels; no GPU or heavyweight extras.
- Scenario: `art-iris-fixed-variation-v1` (ART 1.20.1 + scikit-learn 1.6.1).
- Measurement only: counts of correct and stable predictions on fixed Iris input variation.

## Setup

```bash
./setup.sh
```

Or manually:

```bash
/Library/Frameworks/Python.framework/Versions/3.12/bin/python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

## Usage

```bash
.venv/bin/python -m ai_spm_testbed health
.venv/bin/python -m ai_spm_testbed targets
.venv/bin/python -m ai_spm_testbed run-art
```

`run-art` prints exactly one JSON object. Failed or unavailable executions use
`"execution_status": "ERROR"` and `"measurements": null`.

## Security notes

- No credentials are required; no `.env` file is used.
- OWASP AIVP metadata is recorded only. It is not installed or started here.
- The runner uses fixed, non-adaptive rounding and bundled Iris data.
- Dataset labels measure task accuracy only and carry no security verdict.
