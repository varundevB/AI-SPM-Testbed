"""Local spool worker for cloud ART jobs."""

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
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .runner import _error_result

ROOT = Path(__file__).resolve().parents[1]
UUID_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)

DEFAULT_POLL_INTERVAL = 1.0
DEFAULT_HEARTBEAT_INTERVAL = 5.0
DEFAULT_TIMEOUT_SECONDS = 120.0
RUNNER_MODULE = "ai_spm_testbed.runner"


def is_valid_job_id(value):
    return isinstance(value, str) and bool(UUID_PATTERN.fullmatch(value))


def jobs_dir_from_env():
    return Path(os.environ.get("AI_SPM_CLOUD_JOBS", "/jobs"))


def paths_for(job_dir, job_id):
    base = Path(job_dir)
    return {
        "request": base / f"{job_id}.request",
        "running": base / f"{job_id}.running",
        "cancel": base / f"{job_id}.cancel",
        "result": base / f"{job_id}.result.json",
    }


def _scan(job_dir, suffix):
    result = []
    try:
        entries = os.scandir(job_dir)
    except FileNotFoundError:
        return result
    with entries:
        for entry in entries:
            if not entry.is_file():
                continue
            name = entry.name
            if not name.endswith(suffix):
                continue
            job_id = name[: -len(suffix)]
            if is_valid_job_id(job_id):
                result.append(job_id)
    return sorted(result)


def find_requests(job_dir):
    return _scan(Path(job_dir), ".request")


def find_running(job_dir):
    return _scan(Path(job_dir), ".running")


def find_results(job_dir):
    return _scan(Path(job_dir), ".result.json")


def claim_job(job_dir, job_id):
    if not is_valid_job_id(job_id):
        return False
    job_dir = Path(job_dir)
    p = paths_for(job_dir, job_id)
    if not p["request"].exists():
        return False
    if p["running"].exists():
        return False
    try:
        fd = os.open(str(p["running"]), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        os.close(fd)
    except (FileExistsError, OSError):
        return False
    try:
        p["request"].unlink()
    except FileNotFoundError:
        pass
    return True


def requeue_job(job_dir, job_id):
    if not is_valid_job_id(job_id):
        return False
    job_dir = Path(job_dir)
    p = paths_for(job_dir, job_id)
    if not p["running"].exists():
        return False
    if p["request"].exists():
        try:
            p["running"].unlink()
        except FileNotFoundError:
            pass
        return False
    try:
        p["running"].rename(p["request"])
    except OSError:
        return False
    return True


def recover_abandoned(job_dir):
    job_dir = Path(job_dir)
    job_dir.mkdir(parents=True, exist_ok=True)
    recovered = []
    for job_id in find_running(job_dir):
        p = paths_for(job_dir, job_id)
        if p["cancel"].exists() or p["result"].exists():
            try:
                p["running"].unlink()
            except FileNotFoundError:
                pass
            continue
        if requeue_job(job_dir, job_id):
            recovered.append(job_id)
    return recovered


def write_heartbeat(job_dir, status="idle", current_job=None):
    job_dir = Path(job_dir)
    job_dir.mkdir(parents=True, exist_ok=True)
    path = job_dir / ".worker-ready"
    payload = {
        "status": status,
        "updated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "current_job": current_job if (current_job is None or is_valid_job_id(current_job)) else None,
    }
    tmp = path.with_name(f".{path.name}.tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, separators=(",", ":"))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    try:
        os.utime(path, None)
    except OSError:
        pass
    return path


def _terminate_process(process):
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            process.terminate()
        except (ProcessLookupError, PermissionError, OSError):
            pass
    deadline = time.monotonic() + 5.0
    while process.poll() is None and time.monotonic() < deadline:
        time.sleep(0.05)
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                process.kill()
            except (ProcessLookupError, PermissionError, OSError):
                pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _runner_environment():
    env = {}
    for key in ("PATH", "TMPDIR", "LANG", "SYSTEMROOT"):
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    env.update({"OMP_NUM_THREADS": "1", "OPENBLAS_NUM_THREADS": "1"})
    return env


def execute_runner(job_dir, job_id, cancel_path, timeout_seconds=DEFAULT_TIMEOUT_SECONDS, heartbeat_interval=DEFAULT_HEARTBEAT_INTERVAL, job_started=None):
    job_dir = Path(job_dir)
    cancel_path = Path(cancel_path)
    if job_started is None:
        job_started = time.perf_counter()
    process = subprocess.Popen(
        [sys.executable, "-m", RUNNER_MODULE],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=str(ROOT),
        env=_runner_environment(),
        start_new_session=True,
    )
    cancelled = False
    timed_out = False
    last_heartbeat = time.monotonic()
    deadline = last_heartbeat + timeout_seconds
    write_heartbeat(job_dir, "busy", job_id)
    try:
        while process.poll() is None:
            now = time.monotonic()
            if cancel_path.exists():
                cancelled = True
                _terminate_process(process)
                break
            if now >= deadline:
                timed_out = True
                _terminate_process(process)
                break
            if now - last_heartbeat >= heartbeat_interval:
                write_heartbeat(job_dir, "busy", job_id)
                last_heartbeat = now
            time.sleep(0.1)
    except BaseException:
        _terminate_process(process)
        raise

    try:
        stdout, stderr = process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        _terminate_process(process)
        stdout, stderr = process.communicate()

    if cancelled:
        return True, None, False
    if timed_out:
        return False, _error_result(job_started), True

    if process.returncode != 0:
        return False, _error_result(job_started), False

    try:
        payload = json.loads(stdout)
    except (json.JSONDecodeError, TypeError):
        return False, _error_result(job_started), False

    if not isinstance(payload, dict):
        return False, _error_result(job_started), False

    return False, payload, False


def write_result_atomic(job_dir, job_id, payload):
    job_dir = Path(job_dir)
    job_dir.mkdir(parents=True, exist_ok=True)
    result_path = paths_for(job_dir, job_id)["result"]
    fd, tmp_name = tempfile.mkstemp(prefix=f".{job_id}.result.", suffix=".tmp", dir=str(job_dir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, result_path)
    finally:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
    return result_path


def process_one(job_dir, timeout_seconds=DEFAULT_TIMEOUT_SECONDS, heartbeat_interval=DEFAULT_HEARTBEAT_INTERVAL):
    job_dir = Path(job_dir)
    job_dir.mkdir(parents=True, exist_ok=True)
    recover_abandoned(job_dir)

    candidates = find_requests(job_dir)
    if not candidates:
        write_heartbeat(job_dir, "idle", None)
        return None

    job_id = candidates[0]
    if not claim_job(job_dir, job_id):
        write_heartbeat(job_dir, "idle", None)
        return None

    p = paths_for(job_dir, job_id)
    write_heartbeat(job_dir, "busy", job_id)

    if p["cancel"].exists():
        try:
            p["running"].unlink()
        except FileNotFoundError:
            pass
        write_heartbeat(job_dir, "idle", None)
        return job_id

    job_started = time.perf_counter()
    cancelled, payload, _timed_out = execute_runner(
        job_dir,
        job_id,
        p["cancel"],
        timeout_seconds=timeout_seconds,
        heartbeat_interval=heartbeat_interval,
        job_started=job_started,
    )

    if cancelled or p["cancel"].exists():
        try:
            p["running"].unlink()
        except FileNotFoundError:
            pass
        write_heartbeat(job_dir, "idle", None)
        return job_id

    if payload is None:
        payload = _error_result(job_started)

    try:
        write_result_atomic(job_dir, job_id, payload)
    finally:
        try:
            p["running"].unlink()
        except FileNotFoundError:
            pass
    write_heartbeat(job_dir, "idle", None)
    return job_id


class CloudWorker:
    def __init__(self, job_dir=None, poll_interval=DEFAULT_POLL_INTERVAL, heartbeat_interval=DEFAULT_HEARTBEAT_INTERVAL, timeout_seconds=DEFAULT_TIMEOUT_SECONDS):
        self.job_dir = Path(job_dir) if job_dir is not None else jobs_dir_from_env()
        self.poll_interval = poll_interval
        self.heartbeat_interval = heartbeat_interval
        self.timeout_seconds = timeout_seconds

    def recover(self):
        return recover_abandoned(self.job_dir)

    def process_one(self):
        return process_one(
            self.job_dir,
            timeout_seconds=self.timeout_seconds,
            heartbeat_interval=self.heartbeat_interval,
        )

    def run(self, once=False, max_jobs=None):
        self.job_dir.mkdir(parents=True, exist_ok=True)
        self.recover()
        processed_count = 0
        write_heartbeat(self.job_dir, "idle", None)
        while True:
            job_id = self.process_one()
            if job_id is not None:
                processed_count += 1
                if max_jobs is not None and processed_count >= max_jobs:
                    break
                continue
            if once:
                break
            time.sleep(self.poll_interval)
        return processed_count


def run_worker(job_dir=None, poll_interval=DEFAULT_POLL_INTERVAL, heartbeat_interval=DEFAULT_HEARTBEAT_INTERVAL, timeout_seconds=DEFAULT_TIMEOUT_SECONDS, once=False, max_jobs=None):
    worker = CloudWorker(
        job_dir=job_dir,
        poll_interval=poll_interval,
        heartbeat_interval=heartbeat_interval,
        timeout_seconds=timeout_seconds,
    )
    return worker.run(once=once, max_jobs=max_jobs)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="ai_spm_testbed.cloud_worker")
    parser.add_argument("--jobs-dir", default=None)
    parser.add_argument("--poll-interval", type=float, default=DEFAULT_POLL_INTERVAL)
    parser.add_argument("--heartbeat-interval", type=float, default=DEFAULT_HEARTBEAT_INTERVAL)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--max-jobs", type=int, default=None)
    args = parser.parse_args(argv)

    job_dir = Path(args.jobs_dir) if args.jobs_dir else jobs_dir_from_env()
    run_worker(
        job_dir=job_dir,
        poll_interval=args.poll_interval,
        heartbeat_interval=args.heartbeat_interval,
        timeout_seconds=args.timeout,
        once=args.once,
        max_jobs=args.max_jobs,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


# Compatibility aliases for alternate naming conventions.
claim = claim_job
recover = recover_abandoned
process = process_one
process_job = process_one
run = run_worker
run_cloud_worker = run_worker
CloudSpoolWorker = CloudWorker
SpoolWorker = CloudWorker
