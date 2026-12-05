#!/usr/bin/env bash
set -euo pipefail

testbed_python="${AI_SPM_TESTBED_PYTHON:-python3.12}"

"$testbed_python" -c 'import sys; sys.exit(0 if sys.version_info[:2] == (3, 12) else "Python 3.12 is required")'
"$testbed_python" -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: -r requirements.txt

echo "Environment ready. Use: .venv/bin/python -m ai_spm_testbed run-art"
