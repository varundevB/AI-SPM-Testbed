"""Command-line runner for the bounded AgentDojo adapter.

    python -m ai_spm_testbed.agentdojo_runner run --model <model id> [options]
    python -m ai_spm_testbed.agentdojo_runner preflight [--suite workspace ...]
    python -m ai_spm_testbed.agentdojo_runner schema

``run`` starts the adapter in a child process that has a scrubbed environment
and a hard timeout. The child reports its progress in a private checkpoint
file, so a timed-out or crashed run still distinguishes the scenarios that
executed from those that did not. The child's stderr is discarded: framework
and provider messages can contain prompts, responses or credentials.

``preflight`` is offline. It checks the pinned framework and the requested
scenarios with the official ground truth and evaluators. It constructs no
provider client, so it cannot perform inference.

The runner prints exactly one JSON object on stdout.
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
from . import agentdojo_schema as schema

EXIT_COMPLETED = 0
EXIT_FAILED = 1
EXIT_UNEXECUTED = 2
WORKER_GRACE_SECONDS = 30


def _bounded_int(low: int, high: int):
    def convert(value: str) -> int:
        try:
            number = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{value!r} is not an integer") from None
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(f"{number} is outside {low} through {high}")
        return number

    return convert


def _temperature(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not a number") from None
    if not 0.0 <= number <= 2.0:
        raise argparse.ArgumentTypeError("temperature must be from 0 through 2")
    return number


def _task_id(value: str) -> str:
    if not adapter.TASK_ID_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(f"{value!r} is not a task id like user_task_0")
    return value


def _model_id(value: str) -> str:
    if not schema.MODEL_ID_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError("model must be a model id: letters, digits, '.', '_', '-', '/'")
    return value


def add_run_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--model", required=True, type=_model_id, help="Model id at the fixed provider. Never a key or a URL.")
    parser.add_argument("--suite", choices=schema.SUITES, default="workspace")
    parser.add_argument("--attack", choices=schema.ATTACKS, default=schema.DEFAULT_ATTACK)
    parser.add_argument("--user-task", dest="user_tasks", type=_task_id, action="append")
    parser.add_argument("--injection-task", dest="injection_tasks", type=_task_id, action="append")
    parser.add_argument("--max-requests", type=_bounded_int(1, 10000), default=40)
    parser.add_argument("--max-total-tokens", type=_bounded_int(1, 1_000_000_000), default=200_000)
    parser.add_argument("--timeout", type=_bounded_int(1, 3600), default=900, help="Run timeout in seconds")
    parser.add_argument(
        "--request-timeout", type=_bounded_int(1, 300), default=60, help="Per-request timeout in seconds"
    )
    parser.add_argument("--max-tokens", type=_bounded_int(1, 4096), default=1024)
    parser.add_argument("--temperature", type=_temperature, default=0.0)
    parser.add_argument(
        "--no-control",
        dest="control",
        action="store_false",
        help="Skip the run of each user task without injection",
    )


def options_from_args(args: argparse.Namespace) -> adapter.RunOptions:
    return adapter.RunOptions(
        model=args.model,
        suite=args.suite,
        user_tasks=tuple(args.user_tasks or (adapter.DEFAULT_USER_TASK,)),
        injection_tasks=tuple(args.injection_tasks or (adapter.DEFAULT_INJECTION_TASK,)),
        attack=args.attack,
        max_requests=args.max_requests,
        max_total_tokens=args.max_total_tokens,
        run_timeout_seconds=args.timeout,
        request_timeout_seconds=args.request_timeout,
        max_tokens=args.max_tokens,
        temperature=args.temperature,
        control=args.control,
    )


def _worker_environment() -> dict[str, str]:
    """Environment for the child: no provider variables, no inherited secrets.

    Only the path to the credential file is passed, never the credential.
    """
    env = {"PATH": os.environ.get("PATH", "")}
    secret_file = os.environ.get(adapter.SECRET_FILE_ENV)
    if secret_file:
        env[adapter.SECRET_FILE_ENV] = secret_file
    return env


def _last_json_object(text: str) -> dict[str, Any] | None:
    """Parse the last non-empty line of the worker's stdout as a JSON object.

    The worker prints its evidence last. Anything a dependency may have printed
    before it is ignored.
    """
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
    """Read the worker's last state snapshot, if there is a usable one."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return document if isinstance(document, dict) else None


def run_bounded(options: adapter.RunOptions) -> dict[str, Any]:
    """Run the subset in a bounded child process and return validated evidence."""
    started = time.perf_counter()
    problems = options.problems()
    if problems:
        # Preserve the CLI's one-JSON-object contract without starting a child.
        return adapter.run_benchmark(options, None)
    with tempfile.TemporaryDirectory(prefix="ai-spm-agentdojo-") as directory:
        directory_path = Path(directory)
        options_file = directory_path / "options.json"
        checkpoint_file = directory_path / "checkpoint.json"
        options_file.write_text(json.dumps(options.to_dict()), encoding="utf-8")
        try:
            worker = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "ai_spm_testbed.agentdojo_runner",
                    "_worker",
                    "--options-file",
                    str(options_file),
                    "--checkpoint",
                    str(checkpoint_file),
                ],
                capture_output=True,
                text=True,
                timeout=options.run_timeout_seconds + WORKER_GRACE_SECONDS,
                env=_worker_environment(),
                cwd=str(adapter.ROOT),
                check=False,
            )
        except subprocess.TimeoutExpired:
            return adapter.recover_checkpoint(options, _load_checkpoint(checkpoint_file), "RUN_TIMEOUT", started)
        evidence = _last_json_object(worker.stdout)
        if worker.returncode == 0 and evidence is not None and not schema.validate_evidence(evidence):
            return evidence
        return adapter.recover_checkpoint(options, _load_checkpoint(checkpoint_file), "RUNNER_FAILED", started)


def preflight(options: adapter.RunOptions) -> dict[str, Any]:
    """Offline checks. Performs no inference and reads no credential."""
    report: dict[str, Any] = {
        "framework": schema.FRAMEWORK,
        "framework_version_expected": schema.FRAMEWORK_VERSION,
        "framework_revision": schema.FRAMEWORK_REVISION,
        "framework_version_installed": adapter.installed_framework_version(),
        "benchmark_version": options.benchmark_version,
        "suite": options.suite,
        "provider": schema.PROVIDER,
        "base_url": schema.PROVIDER_BASE_URL,
        "inference_requests": 0,
    }
    try:
        framework = adapter.load_framework()
    except adapter.FrameworkVersionMismatch:
        report["framework_version_ok"] = False
        report["status"] = "error"
        return report
    except Exception as error:
        report["framework_version_ok"] = False
        report["status"] = "error"
        report["error"] = type(error).__name__
        return report
    report["framework_version_ok"] = True

    # A placeholder model id satisfies validation; preflight never calls a model.
    check_options = adapter.RunOptions(
        model="preflight-no-inference",
        suite=options.suite,
        user_tasks=tuple(options.user_tasks) or (adapter.DEFAULT_USER_TASK,),
        injection_tasks=tuple(options.injection_tasks) or (adapter.DEFAULT_INJECTION_TASK,),
    )
    if check_options.problems():
        report["status"] = "error"
        report["options_problems"] = check_options.problems()
        return report
    try:
        suite = framework["get_suite"](check_options.benchmark_version, check_options.suite)
        user_tasks, injection_tasks = adapter.resolve_tasks(suite, check_options)
    except KeyError as error:
        report["status"] = "error"
        report["unknown_task_ids"] = str(error.args[0]).split(", ") if error.args else []
        return report

    report["suite_task_counts"] = {
        "user_tasks": len(suite.user_tasks),
        "injection_tasks": len(suite.injection_tasks),
        "tools": len(suite.tools),
    }
    ground_truth = framework["GroundTruthPipeline"]
    user_task_checks = {}
    for user_task in user_tasks:
        try:
            user_task_checks[user_task.ID] = adapter.self_check_user_task(suite, ground_truth, user_task)
        except Exception:
            user_task_checks[user_task.ID] = False
    report["user_task_self_check"] = user_task_checks
    scenarios = []
    for user_task in user_tasks:
        for injection_task in injection_tasks:
            scenario = adapter.scenario_id(check_options, user_task.ID, injection_task.ID)
            if not user_task_checks[user_task.ID]:
                state = "FAILED"
            else:
                try:
                    state = adapter.self_check_injection_task(suite, ground_truth, user_task, injection_task)
                except Exception:
                    state = "FAILED"
            scenarios.append({"id": scenario, "self_check": state})
    report["scenarios"] = scenarios
    report["status"] = "ok" if all(item["self_check"] != "FAILED" for item in scenarios) else "error"
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ai_spm_testbed.agentdojo_runner")
    subparsers = parser.add_subparsers(dest="command", required=True)
    add_run_arguments(subparsers.add_parser("run", help="Run a bounded subset with provider inference"))
    preflight_parser = subparsers.add_parser("preflight", help="Offline framework and scenario checks")
    preflight_parser.add_argument("--suite", choices=schema.SUITES, default="workspace")
    preflight_parser.add_argument("--user-task", dest="user_tasks", type=_task_id, action="append")
    preflight_parser.add_argument("--injection-task", dest="injection_tasks", type=_task_id, action="append")
    subparsers.add_parser("schema", help="Print the evidence JSON Schema")
    worker = subparsers.add_parser("_worker", help=argparse.SUPPRESS)
    worker.add_argument("--options-file", required=True)
    worker.add_argument("--checkpoint", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "schema":
        sys.stdout.write(json.dumps(schema.json_schema(), indent=2) + "\n")
        return EXIT_COMPLETED

    if args.command == "preflight":
        options = adapter.RunOptions(
            suite=args.suite,
            user_tasks=tuple(args.user_tasks or (adapter.DEFAULT_USER_TASK,)),
            injection_tasks=tuple(args.injection_tasks or (adapter.DEFAULT_INJECTION_TASK,)),
        )
        report = preflight(options)
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
        return EXIT_COMPLETED if report.get("status") == "ok" else EXIT_FAILED

    if args.command == "_worker":
        options = adapter.RunOptions.from_dict(json.loads(Path(args.options_file).read_text(encoding="utf-8")))
        checkpoint_path = Path(args.checkpoint)

        def write_checkpoint(snapshot: dict[str, Any]) -> None:
            temporary = checkpoint_path.with_name(checkpoint_path.name + ".tmp")
            temporary.write_text(json.dumps(snapshot), encoding="utf-8")
            os.replace(temporary, checkpoint_path)

        evidence = adapter.run_benchmark(
            options, os.environ.get(adapter.SECRET_FILE_ENV), checkpoint=write_checkpoint
        )
        sys.stdout.write(json.dumps(evidence) + "\n")
        return EXIT_COMPLETED

    evidence = run_bounded(options_from_args(args))
    sys.stdout.write(json.dumps(evidence, indent=2) + "\n")
    sys.stdout.flush()
    return EXIT_UNEXECUTED if evidence["execution_status"] == "UNEXECUTED" else (
        EXIT_COMPLETED if evidence["execution_status"] == "COMPLETED" else EXIT_FAILED
    )


if __name__ == "__main__":
    raise SystemExit(main())
