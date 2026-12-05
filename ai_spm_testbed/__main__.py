"""Command-line entry point: ``python -m ai_spm_testbed``."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

from .health import health
from .runner import _error_result
from .targets import targets


def bounded_art() -> dict:
    started = time.perf_counter()
    environment = {key: os.environ[key] for key in ("PATH", "TMPDIR", "LANG", "SYSTEMROOT") if key in os.environ}
    environment.update(OMP_NUM_THREADS="1", OPENBLAS_NUM_THREADS="1")
    try:
        job = subprocess.run(
            [sys.executable, "-m", "ai_spm_testbed.runner"],
            capture_output=True, text=True, check=True, timeout=120, env=environment,
        )
        return json.loads(job.stdout)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return _error_result(started)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ai_spm_testbed")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("run-art", help="Run the ART Iris controlled variation scenario")
    subparsers.add_parser("health", help="Report runner dependency availability")
    subparsers.add_parser("targets", help="List target availability")

    args = parser.parse_args(argv)
    if args.command == "run-art":
        result = bounded_art()
    elif args.command == "health":
        result = health()
    elif args.command == "targets":
        result = targets()
    else:  # pragma: no cover
        parser.error(f"unknown command: {args.command}")
        return 2

    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    sys.stdout.flush()
    return int(result.get("execution_status") == "ERROR" or result.get("status") == "error")


if __name__ == "__main__":
    raise SystemExit(main())
