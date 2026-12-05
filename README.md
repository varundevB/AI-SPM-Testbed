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
python3.12 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: -r requirements.txt
```

Set `AI_SPM_TESTBED_PYTHON` to an alternate Python 3.12 executable when
needed. See `.env.example` for the setup-time setting.

## Usage

```bash
.venv/bin/python -m ai_spm_testbed health
.venv/bin/python -m ai_spm_testbed targets
.venv/bin/python -m ai_spm_testbed run-art
```

`run-art` runs the fixed CPU job with a 120-second limit and one native math
thread. It prints one JSON object. Failed, timed-out or unavailable runs exit
with status 1 and emit `"execution_status": "ERROR"` with null measurements.

## Security notes

- The runner requires no credentials and starts without the caller’s provider environment.
- OWASP AIVP metadata is recorded only. It is not installed or started here.
- The runner uses fixed, non-adaptive rounding and bundled Iris data.
- Dataset labels measure task accuracy only and carry no security verdict.
