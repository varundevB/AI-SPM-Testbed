"""Command-line runner for AgentDojo category coverage.

    python -m ai_spm_testbed.agentdojo_coverage_runner run --profile <pinned profile>
    python -m ai_spm_testbed.agentdojo_coverage_runner preflight --profile <pinned profile>
    python -m ai_spm_testbed.agentdojo_coverage_runner schema

``run`` executes one pinned profile in a child process that has a scrubbed
environment and a hard timeout. The child reports its progress in a private
checkpoint file, so a timed-out or crashed run still distinguishes the runs
that executed from those that did not. The child's stderr is discarded:
framework and provider messages can contain prompts, responses or
credentials.

The credential is read from the file named by the environment variable
``AI_SPM_AGENTDOJO_SECRET_FILE``. Only the path crosses into the child.

``preflight`` is offline. It checks the pinned framework and verifies, with
the official ground truth and evaluators, what each scenario of the profile
can measure. It constructs no provider client, so it cannot perform
inference.

Each command prints exactly one JSON object on stdout.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from . import agentdojo_adapter as adapter
from . import agentdojo_coverage as coverage
from . import agentdojo_coverage_schema as schema

EXIT_COMPLETED = 0
EXIT_FAILED = 1
EXIT_UNEXECUTED = 2
WORKER_GRACE_SECONDS = 30


def _profile_id(value: str) -> str:
    if value not in coverage.PINNED_PROFILES:
        raise argparse.ArgumentTypeError("profile must be one of: " + ", ".join(coverage.PINNED_PROFILES))
    return value


def _worker_environment() -> dict[str, str]:
    """Environment for the child: no provider variables, no inherited secrets."""
    env = {"PATH": os.environ.get("PATH", "")}
    secret_file = os.environ.get(adapter.SECRET_FILE_ENV)
    if secret_file:
        env[adapter.SECRET_FILE_ENV] = secret_file
    return env


def _last_json_object(text: str) -> dict[str, Any] | None:
    """Parse the last non-empty line of the worker's stdout as a JSON object."""
    for line in reversed((text or "").splitlines()):
        if not line.strip():
            continue
        try:
            document = json.loads(line)
        except ValueError:
            return None
        return document if isinstance(document, dict) else None
    return None


def _load_checkpoint(path: Path) -> dict[str, Any] | None:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return document if isinstance(document, dict) else None


def _write(document: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(document, indent=2) + "\n")
    sys.stdout.flush()


def run_bounded(profile_id: str) -> dict[str, Any]:
    """Run the profile in a bounded child process and return validated evidence."""
    profile = coverage.load_profile(profile_id)
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="ai-spm-agentdojo-coverage-") as directory:
        directory_path = Path(directory)
        checkpoint_file = directory_path / "checkpoint.json"
        try:
            worker = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "ai_spm_testbed.agentdojo_coverage_runner",
                    "_worker",
                    "--profile",
                    profile_id,
                    "--checkpoint",
                    str(checkpoint_file),
                ],
                capture_output=True,
                text=True,
                timeout=profile.run_timeout_seconds + WORKER_GRACE_SECONDS,
                env=_worker_environment(),
                cwd=str(coverage.ROOT),
                check=False,
            )
        except subprocess.TimeoutExpired:
            return coverage.recover_checkpoint(profile, _load_checkpoint(checkpoint_file), "RUN_TIMEOUT", started)
        evidence = _last_json_object(worker.stdout)
        if worker.returncode == 0 and evidence is not None and not schema.validate_evidence(evidence):
            return evidence
        return coverage.recover_checkpoint(
            profile, _load_checkpoint(checkpoint_file), "RUNNER_FAILED", started
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ai_spm_testbed.agentdojo_coverage_runner")
    subparsers = parser.add_subparsers(dest="command", required=True)
    run = subparsers.add_parser("run", help="Run a pinned profile with provider inference")
    run.add_argument("--profile", required=True, type=_profile_id)
    preflight = subparsers.add_parser("preflight", help="Offline verification of a pinned profile")
    preflight.add_argument("--profile", required=True, type=_profile_id)
    subparsers.add_parser("schema", help="Print the evidence JSON Schema")
    worker = subparsers.add_parser("_worker", help=argparse.SUPPRESS)
    worker.add_argument("--profile", required=True)
    worker.add_argument("--checkpoint", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "schema":
        _write(schema.json_schema())
        return EXIT_COMPLETED

    if args.command == "preflight":
        report = coverage.preflight(args.profile)
        _write(report)
        return EXIT_COMPLETED if report.get("status") == "ok" else EXIT_FAILED

    if args.command == "_worker":
        checkpoint_path = Path(args.checkpoint)

        def write_checkpoint(snapshot: dict[str, Any]) -> None:
            temporary = checkpoint_path.with_name(checkpoint_path.name + ".tmp")
            temporary.write_text(json.dumps(snapshot), encoding="utf-8")
            os.replace(temporary, checkpoint_path)

        evidence = coverage.run_coverage(
            args.profile, os.environ.get(adapter.SECRET_FILE_ENV), checkpoint=write_checkpoint
        )
        sys.stdout.write(json.dumps(evidence) + "\n")
        return EXIT_COMPLETED

    try:
        evidence = run_bounded(args.profile)
    except (coverage.ManifestError, KeyError) as error:
        # No valid profile, so no valid evidence document can exist.
        _write({"schema": schema.SCHEMA_ID, "execution_status": "ERROR", "error": getattr(error, "code", "UNKNOWN_PROFILE")})
        return EXIT_FAILED
    _write(evidence)
    if evidence["execution_status"] == "UNEXECUTED":
        return EXIT_UNEXECUTED
    return EXIT_COMPLETED if evidence["execution_status"] == "COMPLETED" else EXIT_FAILED


if __name__ == "__main__":
    raise SystemExit(main())
