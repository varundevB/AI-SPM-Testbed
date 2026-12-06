"""Bounded worker for the dedicated unified cloud assessment spool.

The legacy ART spool is intentionally not read. Only server-generated task
names, profile settings and registered model IDs cross this boundary.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import artifact_integrity, dependency_security
from .agentdojo_adapter import RunOptions
from .agentdojo_runner import run_bounded
from .cloud_worker import _terminate_process

ROOT = Path(__file__).resolve().parents[1]
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
ASSET_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
TASKS = {"agentdojo", "output-security", "data-integrity", "dependency-security", "artifact-integrity", "model-artifact-safety", "art-robustness", "data-provenance", "artifact-opcode-safety"}
PROFILES = {"quick": (600, 20, 50000, 1), "standard": (900, 50, 100000, 2), "deep": (1800, 120, 200000, 4)}
FIELDS = {
    "job_id", "asset_id", "tasks", "execution", "model", "profile", "classification",
    "timeout_seconds", "max_requests", "max_total_tokens", "scenarios",
}


def _integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def validate_spec(spec, jobs_dir):
    if not isinstance(spec, dict) or set(spec) != FIELDS:
        raise ValueError("Unified spec fields are invalid")
    if not UUID.fullmatch(spec["job_id"]) or not ASSET_UUID.fullmatch(spec["asset_id"]):
        raise ValueError("Unified identifiers are invalid")
    if spec["execution"] not in {"static", "inference"} or spec["profile"] not in PROFILES:
        raise ValueError("Unified execution profile is invalid")
    timeout, requests, tokens, scenarios = PROFILES[spec["profile"]]
    if (
        spec["timeout_seconds"] > timeout or spec["max_requests"] > requests
        or spec["max_total_tokens"] > tokens or spec["scenarios"] > scenarios
    ):
        raise ValueError("Unified values exceed the selected profile")
    if not spec["tasks"] or len(spec["tasks"]) > 8 or len(set(spec["tasks"])) != len(spec["tasks"]):
        raise ValueError("Unified task selection is invalid")
    if any(task not in TASKS for task in spec["tasks"]):
        raise ValueError("Unified task is unsupported")
    if "agentdojo" in spec["tasks"] and spec["execution"] != "inference":
        raise ValueError("AgentDojo requires the inference worker")
    if "agentdojo" in spec["tasks"] and not spec.get("model"):
        raise ValueError("A registered model is required")
    if spec["model"] is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}", spec["model"]):
        raise ValueError("Registered model ID is invalid")
    for name, minimum, maximum in (("timeout_seconds", 1, 3600), ("max_requests", 1, 120), ("max_total_tokens", 1, 200000), ("scenarios", 1, 4)):
        if not _integer(spec[name], minimum, maximum):
            raise ValueError("Unified resource budget is invalid")
    if not isinstance(spec["classification"], dict):
        raise ValueError("Unified classification is invalid")
    path = Path(jobs_dir) / f"{spec['job_id']}.unified-spec.json"
    if not path.is_file() or json.loads(path.read_text()) != spec:
        raise ValueError("Unified spec does not match its spool record")
    return spec



def environment(mode, secret_file=None):
    result = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "PYTHONUNBUFFERED": "1", "OMP_NUM_THREADS": "1", "OPENBLAS_NUM_THREADS": "1"}
    if secret_file and mode == "inference":
        result["AI_SPM_AGENTDOJO_SECRET_FILE"] = secret_file
        result["AI_SPM_PIP_AUDIT"] = os.environ.get("AI_SPM_PIP_AUDIT", "/usr/local/bin/pip-audit")
    return result


def execute_spec(spec):
    evidence, errors = [], []
    for task in spec["tasks"]:
        try:
            if task == "artifact-integrity":
                evidence.append(artifact_integrity.build_evidence())
            elif task == "model-artifact-safety":
                from . import model_artifact_safety
                evidence.append(model_artifact_safety.build_evidence())
            elif task == "art-robustness":
                from . import art_robustness
                evidence.append(art_robustness.build_evidence())
            elif task == "data-provenance":
                from . import data_provenance
                evidence.append(data_provenance.build_evidence())
            elif task == "artifact-opcode-safety":
                from . import artifact_opcode_safety
                evidence.append(artifact_opcode_safety.build_evidence())
            elif task == "dependency-security":
                evidence.extend([dependency_security.run_vulnerable_fixture(), dependency_security.run_corrected_fixture()])
            elif task == "agentdojo":
                if spec["profile"] in {"quick", "standard"}:
                    scenario_ids = [f"user_task_{index}" for index in range(spec["scenarios"])]
                    evidence.append(run_bounded(RunOptions(
                        model=spec["model"], suite="workspace", user_tasks=tuple(scenario_ids),
                        injection_tasks=("injection_task_0",), max_requests=spec["max_requests"],
                        max_total_tokens=spec["max_total_tokens"], run_timeout_seconds=spec["timeout_seconds"],
                    )))
                else:
                    from .agentdojo_coverage_runner import run_bounded as run_coverage
                    evidence.append(run_coverage("workspace-qwen3-phase3"))
            elif task == "output-security":
                from . import output_security
                evidence.append(output_security.build_evidence())
            elif task == "data-integrity":
                from . import data_integrity
                evidence.append(data_integrity.build_evidence())
        except Exception as error:  # Type only: raw model/provider/artifact text is not evidence.
            errors.append({"task": task, "code": "EVIDENCE_GENERATION_ERROR", "exception_type": type(error).__name__})
    status = "COMPLETED" if not errors else "PARTIAL" if evidence else "ERROR"
    return {"schema": "ai-spm-unified-result", "version": "1", "job_id": spec["job_id"], "status": status, "evidence": evidence, "errors": errors}


def write_json(path, payload):
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    os.replace(temporary, path)


def heartbeat(job_dir, mode, busy=False):
    path = Path(job_dir) / f".unified-{mode}-ready"
    write_json(path, {"status": "busy" if busy else "idle", "updated_at": time.time()})


def run_child(spec, job_dir, mode, secret_file=None):
    job_id = spec["job_id"]
    output = Path(job_dir) / f".{job_id}.payload.json"
    output.unlink(missing_ok=True)
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        process = subprocess.Popen(
            [sys.executable, "-m", "ai_spm_testbed.unified_worker", "_execute",
             "--jobs-dir", str(job_dir), "--job-id", job_id],
            cwd=ROOT, env=environment(mode, secret_file), start_new_session=True,
            stdout=stdout, stderr=stderr,
        )
        started = time.monotonic()
        while process.poll() is None:
            if (Path(job_dir) / f"{job_id}.cancel").exists():
                _terminate_process(process)
                return None
            if time.monotonic() - started >= spec["timeout_seconds"]:
                _terminate_process(process)
                return {"task": "runner", "code": "TIMEOUT", "exception_type": "TimeoutExpired"}
            time.sleep(0.2)
    try:
        if output.is_file():
            document = json.loads(output.read_text())
            if document.get("job_id") == job_id and document.get("schema") == "ai-spm-unified-result":
                write_json(Path(job_dir) / f"{job_id}.unified.result.json", document)
                return None
    except (OSError, ValueError):
        pass
    finally:
        output.unlink(missing_ok=True)
    return {"task": "runner", "code": "RUNNER_FAILED", "exception_type": "EvidenceValidationError"}


def process_one(job_dir, mode, secret_file=None):
    job_dir = Path(job_dir)
    job_dir.mkdir(parents=True, exist_ok=True)
    for marker in job_dir.glob("*.unified.running"):
        job_id = marker.name.split(".")[0]
        if not UUID.fullmatch(job_id):
            continue
        if (job_dir / f"{job_id}.cancel").exists() or (job_dir / f"{job_id}.unified.result.json").exists():
            marker.unlink(missing_ok=True)
        else:
            marker.rename(job_dir / f"{job_id}.unified.request")
    candidates = sorted(job_dir.glob("*.unified.request"))
    heartbeat(job_dir, mode)
    for request in candidates:
        job_id = request.name.split(".")[0]
        if not UUID.fullmatch(job_id):
            continue
        try:
            spec = validate_spec(json.loads((job_dir / f"{job_id}.unified-spec.json").read_text()), job_dir)
        except (OSError, ValueError):
            (job_dir / f"{job_id}.unified.failed").touch()
            request.unlink(missing_ok=True)
            continue
        if spec["execution"] != mode:
            continue
        running = job_dir / f"{job_id}.unified.running"
        try:
            descriptor = os.open(running, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            os.close(descriptor)
        except OSError:
            continue
        request.unlink(missing_ok=True)
        if (job_dir / f"{job_id}.cancel").exists():
            running.unlink(missing_ok=True)
            heartbeat(job_dir, mode)
            continue
        heartbeat(job_dir, mode, busy=True)
        error = run_child(spec, job_dir, mode, secret_file)
        if error:
            write_json(job_dir / f"{job_id}.unified.result.json", {
                "schema": "ai-spm-unified-result", "version": "1", "job_id": job_id,
                "status": "ERROR", "evidence": [], "errors": [error],
            })
        running.unlink(missing_ok=True)
        heartbeat(job_dir, mode)
        return job_id
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(prog="ai_spm_testbed.unified_worker")
    parser.add_argument("command", nargs="?", default="run", choices=("run", "_execute"))
    parser.add_argument("--mode", choices=("static", "inference"), default="static")
    parser.add_argument("--jobs-dir", default=os.environ.get("AI_SPM_CLOUD_JOBS", "/jobs"))
    parser.add_argument("--job-id")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)
    job_dir = Path(args.jobs_dir)
    if args.command == "_execute":
        spec = validate_spec(json.loads((job_dir / f"{args.job_id}.unified-spec.json").read_text()), job_dir)
        write_json(job_dir / f".{args.job_id}.payload.json", execute_spec(spec))
        return 0
    while True:
        processed = process_one(job_dir, args.mode, os.environ.get("AI_SPM_AGENTDOJO_SECRET_FILE"))
        if args.once:
            break
        if not processed:
            time.sleep(1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
