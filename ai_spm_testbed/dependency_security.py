"""Read-only dependency vulnerability evidence for AI-SPM check V05-T001.

The module audits an isolated requirements manifest with the pinned official
``pip-audit`` release. It never installs the audited packages and never points
the scanner at the product or testbed runtime environment.

Two evidence shapes are produced:

* ``COMPLETED``: the scanner returned parseable results. An audit with zero
  advisories is clean; an audit with advisories records each unique advisory.
* ``ERROR``: the scanner is missing, crashed, timed out, returned malformed
  output, or the advisory feed was unavailable. A scanner failure is never
  reported as a clean result.

The JSON is score-free and deliberately excludes raw manifests, installed
files, credentials, product scores and untrusted free-form output.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

ROOT = Path(__file__).resolve().parents[1]

SCHEMA_VERSION = "1.0"
BASIS_LIVE = "LIVE"
BASIS_UNIT_FIXTURE = "UNIT_FIXTURE"
FRAMEWORK = "pip-audit"
PINNED_PIP_AUDIT_VERSION = "2.10.1"
SCENARIO = "dependency-vulnerability-audit-v1"
SCENARIO_VERSION = "1"
ASSESSMENT_MODE = "WHITE_BOX"
SCANNER_URL = "https://github.com/pypa/pip-audit"
ADVISORY_FEED_NAME = "pypi"
ADVISORY_FEED_URL = "https://pypi.org/"
VERIFICATION_NAME = "osv"
VERIFICATION_URL = "https://osv.dev/"
OSV_RECORD_URL = "https://api.osv.dev/v1/vulns/"
ADVISORY_DATABASE_URL = "https://github.com/pypa/advisory-database"

MAX_DURATION_MS = 120000
SCANNER_TIMEOUT_SECONDS = 90
VERSION_TIMEOUT_SECONDS = 15

DEFAULT_VULNERABLE_MANIFEST = ROOT / "manifests" / "supplychain" / "dependency-vulnerable.txt"
DEFAULT_CORRECTED_MANIFEST = ROOT / "manifests" / "supplychain" / "dependency-corrected.txt"

LIMITS = (
    "The audit covers an isolated requirements manifest, not the deployed product environment.",
    "Dependencies are read from the manifest; audited packages are never installed into the runtime.",
    "With --no-deps, only exact pins in the manifest are audited; transitive dependencies are not resolved.",
    "Advisory data is a point-in-time snapshot from PyPI/OSV; later advisories or fixes are not retroactively included.",
    "Severity is recorded only when an authoritative advisory source supplies it; otherwise it is null.",
    "The evidence is score-free; AI-SPM-Lab maps it to V05-T001 and applies policy.",
    "A clean advisory result does not prove the absence of unknown vulnerabilities or malicious packages.",
)

_ADVISORY_FEED_ERROR_TOKENS = (
    "vulnerability feed",
    "network may be blocking",
    "could not connect to pypi",
    "could not connect to osv",
    "connection refused",
    "name or service not known",
    "temporary failure in name resolution",
    "nodename nor servname provided",
)

_ERROR_CODES = {
    "PIP_AUDIT_UNAVAILABLE",
    "SCANNER_FAILED",
    "SCANNER_TIMEOUT",
    "ADVISORY_FEED_UNAVAILABLE",
    "INVALID_SCANNER_OUTPUT",
    "MANIFEST_UNREADABLE",
    "EVIDENCE_VALIDATION_FAILED",
}

_UUID_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_PATH_PATTERN = re.compile(r"(?:(?:/|[A-Za-z]:\\)[^\s'\"<>]+)")
_FORBIDDEN_KEYS = {"score", "risk_score", "product_score", "verdict"}
_SECRET_KEYS = {
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "credential",
    "credentials",
    "authorization",
}


class EvidenceValidationError(ValueError):
    """Raised when an evidence object violates the documented schema."""


class InvalidScanOutput(ValueError):
    """Raised when pip-audit output cannot be interpreted safely."""


class AdvisoryLookupUnavailable(RuntimeError):
    """Raised when the OSV verification endpoint cannot be reached."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _duration_ms(started: float) -> int:
    value = int(round((time.perf_counter() - started) * 1000.0))
    return max(0, min(MAX_DURATION_MS, value))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sanitize_message(message: object) -> str:
    text = " ".join(str(message or "").split())
    text = text.replace(str(ROOT), ".")
    text = _PATH_PATTERN.sub("<path>", text)
    if len(text) > 400:
        text = text[:397] + "..."
    return text


def _is_tz_timestamp(value: object) -> bool:
    if not isinstance(value, str) or "T" not in value:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _is_nonempty_str(value: object, limit: int = 500) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit


def _is_int(value: object, minimum: int = 0, maximum: int | None = None) -> bool:
    if type(value) is not int or value < minimum:
        return False
    return maximum is None or value <= maximum


def _require_exact_keys(value: Mapping[str, Any], allowed: Iterable[str], where: str) -> None:
    actual = set(value)
    expected = set(allowed)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        raise EvidenceValidationError(f"{where} keys mismatch (missing={missing}, extra={extra})")


def _assert_safe_tree(value: object, where: str = "$") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise EvidenceValidationError(f"{where} contains a non-string key")
            lowered = key.lower()
            if lowered in _FORBIDDEN_KEYS:
                raise EvidenceValidationError(f"{where} contains forbidden score field {key!r}")
            if lowered in _SECRET_KEYS:
                raise EvidenceValidationError(f"{where} contains forbidden secret field {key!r}")
            _assert_safe_tree(child, f"{where}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _assert_safe_tree(child, f"{where}[{index}]")


def resolve_scanner(explicit: str | Path | None = None) -> str | None:
    """Return an executable pip-audit path, or ``None`` when unavailable."""

    candidates: list[str] = []
    if explicit is not None:
        candidates.append(str(explicit))
    environment_value = os.environ.get("AI_SPM_PIP_AUDIT")
    if environment_value:
        candidates.append(environment_value)
    candidates.append(str(ROOT / ".venv-supplychain" / "bin" / "pip-audit"))
    discovered = shutil.which("pip-audit")
    if discovered:
        candidates.append(discovered)

    for candidate in candidates:
        path = Path(candidate)
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    return None


def _scanner_environment() -> dict[str, str]:
    """Build a minimal environment; credentials from the caller are not inherited."""

    environment: dict[str, str] = {}
    for key in ("PATH", "TMPDIR", "LANG", "HOME", "SYSTEMROOT"):
        value = os.environ.get(key)
        if value is not None:
            environment[key] = value
    environment.update(
        {
            "NO_COLOR": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PYTHONUNBUFFERED": "1",
        }
    )
    return environment


def _run(scanner: str, arguments: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [scanner, *arguments],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
        env=_scanner_environment(),
        cwd=str(ROOT),
    )


def _scanner_version(scanner: str) -> str | None:
    try:
        completed = _run(scanner, ["--version"], VERSION_TIMEOUT_SECONDS)
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    match = re.search(r"pip-audit\s+([0-9][^\s]*)", completed.stdout)
    return match.group(1) if match else None


def invoke_scanner(scanner: str, manifest_path: Path) -> tuple[str | None, subprocess.CompletedProcess[str]]:
    """Read a manifest with pip-audit without installing or resolving dependencies."""

    version = _scanner_version(scanner)
    completed = _run(
        scanner,
        [
            "-r",
            str(manifest_path),
            "--no-deps",
            "--disable-pip",
            "--format",
            "json",
            "--progress-spinner",
            "off",
            "--strict",
            "--aliases",
            "on",
            "--desc",
            "off",
            "--timeout",
            "15",
        ],
        SCANNER_TIMEOUT_SECONDS,
    )
    return version, completed


def _is_feed_error(stderr: object) -> bool:
    lowered = str(stderr or "").lower()
    return any(token in lowered for token in _ADVISORY_FEED_ERROR_TOKENS)


def _unique(values: Iterable[str]) -> list[str]:
    result: list[str] = []
    for value in values:
        if value not in result:
            result.append(value)
    return result


def _parse_scan_payload(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict) or not isinstance(payload.get("dependencies"), list):
        raise InvalidScanOutput("pip-audit JSON has no dependencies list")
    if not payload["dependencies"]:
        raise InvalidScanOutput("pip-audit returned no dependencies for a non-empty manifest")

    packages: list[dict[str, str]] = []
    advisories: list[dict[str, Any]] = []
    seen: dict[tuple[str, tuple[str, ...], tuple[str, ...]], dict[str, Any]] = {}

    for dependency in payload["dependencies"]:
        if not isinstance(dependency, dict):
            raise InvalidScanOutput("dependency entry is not an object")
        name = dependency.get("name")
        version = dependency.get("version")
        vulns = dependency.get("vulns", [])
        if not _is_nonempty_str(name) or not _is_nonempty_str(version, 100):
            raise InvalidScanOutput("dependency entry lacks a name or version")
        if not isinstance(vulns, list):
            raise InvalidScanOutput("dependency vulnerabilities are not a list")
        packages.append({"name": name.lower(), "version": version})
        for vulnerability in vulns:
            if not isinstance(vulnerability, dict):
                raise InvalidScanOutput("vulnerability entry is not an object")
            advisory_id = vulnerability.get("id")
            fix_versions = vulnerability.get("fix_versions", [])
            aliases = vulnerability.get("aliases", [])
            if not _is_nonempty_str(advisory_id, 100):
                raise InvalidScanOutput("vulnerability entry lacks an id")
            if not isinstance(fix_versions, list) or not all(isinstance(v, str) for v in fix_versions):
                raise InvalidScanOutput("vulnerability fix versions are malformed")
            if not isinstance(aliases, list) or not all(isinstance(v, str) for v in aliases):
                raise InvalidScanOutput("vulnerability aliases are malformed")

            key = (advisory_id, tuple(sorted(fix_versions)), tuple(sorted(_unique(aliases))))
            if key in seen:
                seen[key]["reported_occurrences"] += 1
                continue
            advisory = {
                "package": name.lower(),
                "installed_version": version,
                "id": advisory_id,
                "aliases": _unique(aliases),
                "affected_versions": None,
                "fixed_versions": _unique(fix_versions),
                "severity": None,
                "severity_source_url": None,
                "source_url": OSV_RECORD_URL + urllib.parse.quote(advisory_id, safe=""),
                "checked_at": _utc_now(),
                "reported_occurrences": 1,
                "verification_status": "NOT_QUERIED",
            }
            advisories.append(advisory)
            seen[key] = advisory

    vulnerable_packages = {item["package"] for item in advisories}
    return {
        "package_count": len(packages),
        "vulnerable_package_count": len(vulnerable_packages),
        "advisory_count": len(advisories),
        "advisories": advisories,
    }


def _ssl_context() -> Any:
    """Use the bundled CA store when the interpreter has no system trust store."""

    try:
        import ssl

        import certifi

        return ssl.create_default_context(cafile=certifi.where())
    except Exception:  # pragma: no cover - fallback for interpreters without certifi
        return None


def _fetch_osv(advisory_id: str, timeout: int = 10) -> dict[str, Any] | None:
    url = OSV_RECORD_URL + urllib.parse.quote(advisory_id, safe="")
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "ai-spm-testbed/0.1"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=_ssl_context()) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise AdvisoryLookupUnavailable(f"OSV returned HTTP {error.code}") from error
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as error:
        raise AdvisoryLookupUnavailable("OSV verification endpoint is unavailable") from error
    if not isinstance(payload, dict) or not _is_nonempty_str(payload.get("id"), 100):
        raise AdvisoryLookupUnavailable("OSV returned an unexpected record")
    return payload


def _affected_summary(
    record: Mapping[str, Any], package: str
) -> tuple[str | None, list[str], list[str], bool]:
    ranges: list[str] = []
    fixed_versions: list[str] = []
    affected_versions: list[str] = []
    package_found = False
    for affected in record.get("affected", []) or []:
        if not isinstance(affected, dict):
            continue
        affected_package = affected.get("package") or {}
        if not isinstance(affected_package, dict):
            continue
        if str(affected_package.get("name", "")).lower() != package.lower():
            continue
        package_found = True
        for version in affected.get("versions", []) or []:
            if isinstance(version, str):
                affected_versions.append(version)
        for version_range in affected.get("ranges", []) or []:
            if not isinstance(version_range, dict):
                continue
            introduced = None
            fixed = None
            for event in version_range.get("events", []) or []:
                if not isinstance(event, dict):
                    continue
                if "introduced" in event:
                    introduced = str(event["introduced"])
                if "fixed" in event:
                    fixed = str(event["fixed"])
                    fixed_versions.append(fixed)
            if introduced == "0" and fixed:
                ranges.append(f"<{fixed}")
            elif introduced and fixed:
                ranges.append(f">={introduced}, <{fixed}")
            elif fixed:
                ranges.append(f"<{fixed}")
            elif introduced:
                ranges.append(f">={introduced}")
    affected_summary = ", ".join(_unique(ranges)) if ranges else None
    return (
        affected_summary,
        _unique(fixed_versions),
        _unique(affected_versions),
        package_found,
    )


def _severity(record: Mapping[str, Any]) -> tuple[str | None, str | None]:
    label: str | None = None
    database_specific = record.get("database_specific") or {}
    if isinstance(database_specific, dict):
        value = database_specific.get("severity")
        if isinstance(value, str) and value.strip():
            label = value.strip()
    scores: list[str] = []
    for item in record.get("severity", []) or []:
        if isinstance(item, dict) and isinstance(item.get("score"), str) and item["score"].strip():
            scores.append(item["score"].strip())
    return label, ("; ".join(scores) if scores else None)


def _enrich_advisory(
    advisory: dict[str, Any],
    lookup: Callable[[str], dict[str, Any] | None],
) -> dict[str, Any]:
    try:
        primary = lookup(advisory["id"])
    except AdvisoryLookupUnavailable:
        advisory["verification_status"] = "UNAVAILABLE"
        return advisory

    if primary is None:
        advisory["verification_status"] = "NOT_FOUND"
        return advisory

    affected, fixed_versions, affected_versions, package_found = _affected_summary(
        primary, advisory["package"]
    )
    advisory["affected_versions"] = affected
    advisory["fixed_versions"] = _unique([*advisory["fixed_versions"], *fixed_versions])

    # Prefer a human severity label over a raw CVSS vector, regardless of
    # which alias OSV happens to return first.
    severity_label: str | None = None
    severity_vector: str | None = None
    severity_source: str | None = None

    def consider(record: Mapping[str, Any], record_id: str) -> None:
        nonlocal severity_label, severity_vector, severity_source
        label, vector = _severity(record)
        if label is not None and severity_label is None:
            severity_label = label
            severity_source = OSV_RECORD_URL + urllib.parse.quote(record_id, safe="")
        if vector is not None and severity_vector is None:
            severity_vector = vector
            if severity_label is None and severity_source is None:
                severity_source = OSV_RECORD_URL + urllib.parse.quote(record_id, safe="")

    consider(primary, str(primary.get("id")))
    for alias in advisory["aliases"]:
        try:
            alias_record = lookup(alias)
        except AdvisoryLookupUnavailable:
            break
        if alias_record is not None:
            consider(alias_record, alias)

    severity = severity_label or severity_vector
    advisory["severity"] = severity
    advisory["severity_source_url"] = severity_source if severity is not None else None

    installed = advisory["installed_version"]
    if not package_found or (affected_versions and installed not in affected_versions):
        advisory["verification_status"] = "MISMATCH"
    else:
        advisory["verification_status"] = "VERIFIED"
    return advisory


def _verification_status(advisories: list[dict[str, Any]]) -> str:
    if not advisories:
        return "NOT_APPLICABLE"
    statuses = {advisory["verification_status"] for advisory in advisories}
    if "MISMATCH" in statuses:
        return "MISMATCH"
    if statuses == {"VERIFIED"}:
        return "VERIFIED"
    if "VERIFIED" in statuses:
        return "PARTIAL"
    if statuses == {"UNAVAILABLE"}:
        return "UNAVAILABLE"
    return "PARTIAL"


def _base_evidence(
    *,
    run_id: str,
    basis: str,
    observed_at: str,
    duration_ms: int,
    framework_version: str,
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "basis": basis,
        "framework": FRAMEWORK,
        "framework_version": framework_version,
        "scenario": SCENARIO,
        "scenario_version": SCENARIO_VERSION,
        "assessment_mode": ASSESSMENT_MODE,
        "execution_status": "COMPLETED",
        "observed_at": observed_at,
        "duration_ms": duration_ms,
        "measurements": None,
        "error": None,
        "sources": {},
        "limits": list(LIMITS),
    }


def _sources(
    *,
    manifest_label: str,
    manifest_sha256: str | None,
    framework_version: str,
    feed_status: str,
    verification_status: str,
) -> dict[str, Any]:
    return {
        "scanner": {
            "name": FRAMEWORK,
            "version": framework_version,
            "url": SCANNER_URL,
        },
        "advisory_feed": {
            "name": ADVISORY_FEED_NAME,
            "url": ADVISORY_FEED_URL,
            "status": feed_status,
        },
        "verification": {
            "name": VERIFICATION_NAME,
            "url": VERIFICATION_URL,
            "status": verification_status,
        },
        "manifest": {
            "label": manifest_label,
            "sha256": manifest_sha256,
            "sha256_scope": "bytes of the isolated requirements manifest",
        },
    }


def build_completed_evidence(
    manifest_label: str,
    manifest_sha256: str,
    scan_payload: Any,
    *,
    basis: str = BASIS_UNIT_FIXTURE,
    run_id: str | None = None,
    duration_ms: int = 0,
    framework_version: str = PINNED_PIP_AUDIT_VERSION,
    feed_status: str = "AVAILABLE",
    advisory_lookup: Callable[[str], dict[str, Any] | None] = _fetch_osv,
) -> dict[str, Any]:
    """Build completed evidence from a pip-audit JSON payload.

    ``advisory_lookup`` is injectable so deterministic unit fixtures never
    contact the network. Live runs use the default OSV lookup.
    """

    measurements = _parse_scan_payload(scan_payload)
    cache: dict[str, dict[str, Any] | None | Exception] = {}

    def cached_lookup(advisory_id: str) -> dict[str, Any] | None:
        if advisory_id not in cache:
            try:
                cache[advisory_id] = advisory_lookup(advisory_id)
            except AdvisoryLookupUnavailable as error:
                cache[advisory_id] = error
        value = cache[advisory_id]
        if isinstance(value, Exception):
            raise value
        return value

    for advisory in measurements["advisories"]:
        _enrich_advisory(advisory, cached_lookup)

    verification_status = _verification_status(measurements["advisories"])
    evidence = _base_evidence(
        run_id=run_id or str(uuid.uuid4()),
        basis=basis,
        observed_at=_utc_now(),
        duration_ms=duration_ms,
        framework_version=framework_version,
    )
    evidence["measurements"] = {
        "manifest_label": manifest_label,
        "manifest_sha256": manifest_sha256,
        "package_count": measurements["package_count"],
        "vulnerable_package_count": measurements["vulnerable_package_count"],
        "advisory_count": measurements["advisory_count"],
        "advisories": measurements["advisories"],
    }
    evidence["sources"] = _sources(
        manifest_label=manifest_label,
        manifest_sha256=manifest_sha256,
        framework_version=framework_version,
        feed_status=feed_status,
        verification_status=verification_status,
    )
    validate_evidence(evidence)
    return evidence


def build_error_evidence(
    *,
    code: str,
    message: str,
    manifest_label: str,
    manifest_sha256: str | None,
    basis: str = BASIS_UNIT_FIXTURE,
    run_id: str | None = None,
    duration_ms: int = 0,
    framework_version: str = PINNED_PIP_AUDIT_VERSION,
    feed_status: str = "UNKNOWN",
    verification_status: str = "NOT_APPLICABLE",
) -> dict[str, Any]:
    evidence = _base_evidence(
        run_id=run_id or str(uuid.uuid4()),
        basis=basis,
        observed_at=_utc_now(),
        duration_ms=duration_ms,
        framework_version=framework_version,
    )
    evidence["execution_status"] = "ERROR"
    evidence["measurements"] = None
    evidence["error"] = {"code": code, "message": _sanitize_message(message)}
    evidence["sources"] = _sources(
        manifest_label=manifest_label,
        manifest_sha256=manifest_sha256,
        framework_version=framework_version,
        feed_status=feed_status,
        verification_status=verification_status,
    )
    validate_evidence(evidence)
    return evidence


def audit_manifest(
    manifest_path: str | Path,
    label: str,
    *,
    basis: str = BASIS_LIVE,
    run_id: str | None = None,
    scanner_path: str | Path | None = None,
    advisory_lookup: Callable[[str], dict[str, Any] | None] = _fetch_osv,
) -> dict[str, Any]:
    """Audit one isolated manifest and return strict, score-free evidence."""

    started = time.perf_counter()
    manifest = Path(manifest_path)
    try:
        raw_manifest = manifest.read_bytes()
    except OSError:
        return build_error_evidence(
            code="MANIFEST_UNREADABLE",
            message="The isolated requirements manifest could not be read.",
            manifest_label=label,
            manifest_sha256=None,
            basis=basis,
            run_id=run_id,
            duration_ms=_duration_ms(started),
        )

    digest = _sha256_bytes(raw_manifest)
    scanner = resolve_scanner(scanner_path)
    if scanner is None:
        return build_error_evidence(
            code="PIP_AUDIT_UNAVAILABLE",
            message="The pinned pip-audit executable is not available.",
            manifest_label=label,
            manifest_sha256=digest,
            basis=basis,
            run_id=run_id,
            duration_ms=_duration_ms(started),
        )

    try:
        version, completed = invoke_scanner(scanner, manifest)
    except subprocess.TimeoutExpired:
        return build_error_evidence(
            code="SCANNER_TIMEOUT",
            message="pip-audit exceeded the bounded execution time.",
            manifest_label=label,
            manifest_sha256=digest,
            basis=basis,
            run_id=run_id,
            duration_ms=_duration_ms(started),
        )
    except (OSError, subprocess.SubprocessError):
        return build_error_evidence(
            code="SCANNER_FAILED",
            message="pip-audit could not be executed.",
            manifest_label=label,
            manifest_sha256=digest,
            basis=basis,
            run_id=run_id,
            duration_ms=_duration_ms(started),
        )

    framework_version = version or PINNED_PIP_AUDIT_VERSION
    if version is None:
        return build_error_evidence(
            code="SCANNER_FAILED",
            message="pip-audit version could not be read.",
            manifest_label=label,
            manifest_sha256=digest,
            basis=basis,
            run_id=run_id,
            duration_ms=_duration_ms(started),
            framework_version=framework_version,
        )

    if _is_feed_error(completed.stderr):
        return build_error_evidence(
            code="ADVISORY_FEED_UNAVAILABLE",
            message=_sanitize_message(completed.stderr),
            manifest_label=label,
            manifest_sha256=digest,
            basis=basis,
            run_id=run_id,
            duration_ms=_duration_ms(started),
            framework_version=framework_version,
            feed_status="UNAVAILABLE",
        )

    if completed.returncode not in (0, 1):
        feed_error = _is_feed_error(completed.stderr)
        return build_error_evidence(
            code="ADVISORY_FEED_UNAVAILABLE" if feed_error else "SCANNER_FAILED",
            message=_sanitize_message(completed.stderr) or "pip-audit failed without a safe message.",
            manifest_label=label,
            manifest_sha256=digest,
            basis=basis,
            run_id=run_id,
            duration_ms=_duration_ms(started),
            framework_version=framework_version,
            feed_status="UNAVAILABLE" if feed_error else "UNKNOWN",
        )

    try:
        payload = json.loads(completed.stdout)
        return build_completed_evidence(
            label,
            digest,
            payload,
            basis=basis,
            run_id=run_id,
            duration_ms=_duration_ms(started),
            framework_version=framework_version,
            advisory_lookup=advisory_lookup,
        )
    except (json.JSONDecodeError, InvalidScanOutput):
        feed_error = _is_feed_error(completed.stderr)
        return build_error_evidence(
            code="ADVISORY_FEED_UNAVAILABLE" if feed_error else "INVALID_SCANNER_OUTPUT",
            message=_sanitize_message(completed.stderr) or "pip-audit returned malformed JSON.",
            manifest_label=label,
            manifest_sha256=digest,
            basis=basis,
            run_id=run_id,
            duration_ms=_duration_ms(started),
            framework_version=framework_version,
            feed_status="UNAVAILABLE" if feed_error else "UNKNOWN",
        )
    except EvidenceValidationError:
        return build_error_evidence(
            code="EVIDENCE_VALIDATION_FAILED",
            message="The scanner output did not satisfy the evidence schema.",
            manifest_label=label,
            manifest_sha256=digest,
            basis=basis,
            run_id=run_id,
            duration_ms=_duration_ms(started),
            framework_version=framework_version,
        )


# ---------------------------------------------------------------------------
# Strict schema validation
# ---------------------------------------------------------------------------


def _validate_sources(value: Any, *, manifest_label: str) -> None:
    if not isinstance(value, dict):
        raise EvidenceValidationError("sources must be an object")
    _require_exact_keys(value, {"scanner", "advisory_feed", "verification", "manifest"}, "sources")

    scanner = value["scanner"]
    if not isinstance(scanner, dict):
        raise EvidenceValidationError("sources.scanner must be an object")
    _require_exact_keys(scanner, {"name", "version", "url"}, "sources.scanner")
    if scanner["name"] != FRAMEWORK:
        raise EvidenceValidationError("sources.scanner.name must be pip-audit")
    if not _is_nonempty_str(scanner["version"], 100):
        raise EvidenceValidationError("sources.scanner.version must be a non-empty string")
    if scanner["url"] != SCANNER_URL:
        raise EvidenceValidationError("sources.scanner.url is not the pinned project URL")

    feed = value["advisory_feed"]
    if not isinstance(feed, dict):
        raise EvidenceValidationError("sources.advisory_feed must be an object")
    _require_exact_keys(feed, {"name", "url", "status"}, "sources.advisory_feed")
    if feed["name"] != ADVISORY_FEED_NAME or feed["url"] != ADVISORY_FEED_URL:
        raise EvidenceValidationError("sources.advisory_feed must identify PyPI")
    if feed["status"] not in {"AVAILABLE", "UNAVAILABLE", "UNKNOWN"}:
        raise EvidenceValidationError("sources.advisory_feed.status is not recognised")

    verification = value["verification"]
    if not isinstance(verification, dict):
        raise EvidenceValidationError("sources.verification must be an object")
    _require_exact_keys(verification, {"name", "url", "status"}, "sources.verification")
    if verification["name"] != VERIFICATION_NAME or verification["url"] != VERIFICATION_URL:
        raise EvidenceValidationError("sources.verification must identify OSV")
    if verification["status"] not in {
        "VERIFIED",
        "PARTIAL",
        "UNAVAILABLE",
        "MISMATCH",
        "NOT_APPLICABLE",
        "NOT_QUERIED",
    }:
        raise EvidenceValidationError("sources.verification.status is not recognised")

    manifest = value["manifest"]
    if not isinstance(manifest, dict):
        raise EvidenceValidationError("sources.manifest must be an object")
    _require_exact_keys(manifest, {"label", "sha256", "sha256_scope"}, "sources.manifest")
    if manifest["label"] != manifest_label or not _is_nonempty_str(manifest["label"], 200):
        raise EvidenceValidationError("sources.manifest.label does not match the measurement")
    if manifest["sha256"] is not None and not _SHA256_PATTERN.fullmatch(str(manifest["sha256"])):
        raise EvidenceValidationError("sources.manifest.sha256 must be null or 64 lowercase hex")
    if manifest["sha256_scope"] != "bytes of the isolated requirements manifest":
        raise EvidenceValidationError("sources.manifest.sha256_scope is not documented")


def _validate_measurements(value: Any, *, manifest_label: str, manifest_sha256: str | None) -> None:
    if not isinstance(value, dict):
        raise EvidenceValidationError("measurements must be an object when completed")
    _require_exact_keys(
        value,
        {
            "manifest_label",
            "manifest_sha256",
            "package_count",
            "vulnerable_package_count",
            "advisory_count",
            "advisories",
        },
        "measurements",
    )
    if value["manifest_label"] != manifest_label:
        raise EvidenceValidationError("measurements.manifest_label does not match")
    if value["manifest_sha256"] != manifest_sha256:
        raise EvidenceValidationError("measurements.manifest_sha256 does not match")
    for field in ("package_count", "vulnerable_package_count", "advisory_count"):
        if not _is_int(value[field], 0, 100000):
            raise EvidenceValidationError(f"measurements.{field} must be a non-negative integer")
    if value["vulnerable_package_count"] > value["package_count"]:
        raise EvidenceValidationError("vulnerable package count exceeds package count")
    if not isinstance(value["advisories"], list):
        raise EvidenceValidationError("measurements.advisories must be a list")
    if value["advisory_count"] != len(value["advisories"]):
        raise EvidenceValidationError("measurements.advisory_count does not match details")
    if value["advisory_count"] == 0 and value["vulnerable_package_count"] != 0:
        raise EvidenceValidationError("a clean result cannot name vulnerable packages")
    if value["advisory_count"] > 0 and value["vulnerable_package_count"] == 0:
        raise EvidenceValidationError("advisories require a vulnerable package")

    for advisory in value["advisories"]:
        if not isinstance(advisory, dict):
            raise EvidenceValidationError("advisory detail must be an object")
        _require_exact_keys(
            advisory,
            {
                "package",
                "installed_version",
                "id",
                "aliases",
                "affected_versions",
                "fixed_versions",
                "severity",
                "severity_source_url",
                "source_url",
                "checked_at",
                "reported_occurrences",
                "verification_status",
            },
            "advisory",
        )
        if not _is_nonempty_str(advisory["package"], 200):
            raise EvidenceValidationError("advisory.package must be a non-empty string")
        if not _is_nonempty_str(advisory["installed_version"], 100):
            raise EvidenceValidationError("advisory.installed_version must be a non-empty string")
        if not _is_nonempty_str(advisory["id"], 100):
            raise EvidenceValidationError("advisory.id must be a non-empty string")
        for field in ("aliases", "fixed_versions"):
            if not isinstance(advisory[field], list) or not all(
                _is_nonempty_str(item, 100) for item in advisory[field]
            ):
                raise EvidenceValidationError(f"advisory.{field} must be a list of strings")
        if advisory["affected_versions"] is not None and not _is_nonempty_str(
            advisory["affected_versions"], 300
        ):
            raise EvidenceValidationError("advisory.affected_versions must be null or a string")
        if advisory["severity"] is not None and not _is_nonempty_str(advisory["severity"], 300):
            raise EvidenceValidationError("advisory.severity must be null or a string")
        if advisory["severity_source_url"] is not None and not str(
            advisory["severity_source_url"]
        ).startswith("https://"):
            raise EvidenceValidationError("advisory.severity_source_url must be an HTTPS URL")
        if not str(advisory["source_url"]).startswith("https://"):
            raise EvidenceValidationError("advisory.source_url must be an HTTPS URL")
        if not _is_tz_timestamp(advisory["checked_at"]):
            raise EvidenceValidationError("advisory.checked_at must be a timezone timestamp")
        if not _is_int(advisory["reported_occurrences"], 1, 1000):
            raise EvidenceValidationError("advisory.reported_occurrences must be positive")
        if advisory["verification_status"] not in {
            "VERIFIED",
            "PARTIAL",
            "UNAVAILABLE",
            "MISMATCH",
            "NOT_FOUND",
            "NOT_QUERIED",
        }:
            raise EvidenceValidationError("advisory.verification_status is not recognised")


def validate_evidence(payload: Any) -> None:
    """Validate one dependency evidence object; raise on any deviation."""

    if not isinstance(payload, dict):
        raise EvidenceValidationError("evidence must be a JSON object")
    _assert_safe_tree(payload)
    _require_exact_keys(
        payload,
        {
            "schema_version",
            "run_id",
            "basis",
            "framework",
            "framework_version",
            "scenario",
            "scenario_version",
            "assessment_mode",
            "execution_status",
            "observed_at",
            "duration_ms",
            "measurements",
            "error",
            "sources",
            "limits",
        },
        "evidence",
    )
    if payload["schema_version"] != SCHEMA_VERSION:
        raise EvidenceValidationError("unsupported schema_version")
    if not isinstance(payload["run_id"], str) or not _UUID_PATTERN.fullmatch(payload["run_id"]):
        raise EvidenceValidationError("run_id must be a version 4 UUID")
    if payload["basis"] not in {BASIS_LIVE, BASIS_UNIT_FIXTURE}:
        raise EvidenceValidationError("basis must be LIVE or UNIT_FIXTURE")
    if payload["framework"] != FRAMEWORK:
        raise EvidenceValidationError("framework must be pip-audit")
    if not _is_nonempty_str(payload["framework_version"], 100):
        raise EvidenceValidationError("framework_version must be a non-empty string")
    if payload["scenario"] != SCENARIO or payload["scenario_version"] != SCENARIO_VERSION:
        raise EvidenceValidationError("scenario identifier or version is unsupported")
    if payload["assessment_mode"] != ASSESSMENT_MODE:
        raise EvidenceValidationError("assessment_mode must be WHITE_BOX")
    if payload["execution_status"] not in {"COMPLETED", "ERROR"}:
        raise EvidenceValidationError("execution_status is not recognised")
    if not _is_tz_timestamp(payload["observed_at"]):
        raise EvidenceValidationError("observed_at must be a timezone timestamp")
    if not _is_int(payload["duration_ms"], 0, MAX_DURATION_MS):
        raise EvidenceValidationError("duration_ms is outside the documented bound")

    manifest = payload["sources"].get("manifest") if isinstance(payload["sources"], dict) else None
    manifest_label = manifest.get("label") if isinstance(manifest, dict) else None
    manifest_sha256 = manifest.get("sha256") if isinstance(manifest, dict) else None
    _validate_sources(payload["sources"], manifest_label=manifest_label)

    if payload["execution_status"] == "COMPLETED":
        if payload["error"] is not None:
            raise EvidenceValidationError("completed evidence cannot contain an error")
        if payload["measurements"] is None:
            raise EvidenceValidationError("completed evidence requires measurements")
        if not isinstance(manifest, dict):
            raise EvidenceValidationError("completed evidence requires manifest source")
        if not _SHA256_PATTERN.fullmatch(str(manifest_sha256)):
            raise EvidenceValidationError("completed evidence requires the manifest digest")
        _validate_measurements(
            payload["measurements"],
            manifest_label=manifest_label,
            manifest_sha256=manifest_sha256,
        )
        if payload["sources"]["advisory_feed"]["status"] != "AVAILABLE":
            raise EvidenceValidationError("completed evidence requires an available feed")
    else:
        if payload["measurements"] is not None:
            raise EvidenceValidationError("error evidence must not contain measurements")
        error = payload["error"]
        if not isinstance(error, dict):
            raise EvidenceValidationError("error evidence requires error detail")
        _require_exact_keys(error, {"code", "message"}, "error")
        if error["code"] not in _ERROR_CODES:
            raise EvidenceValidationError("error.code is not recognised")
        if not _is_nonempty_str(error["message"], 500):
            raise EvidenceValidationError("error.message must be a safe non-empty string")
        if error["code"] == "ADVISORY_FEED_UNAVAILABLE":
            if payload["sources"]["advisory_feed"]["status"] != "UNAVAILABLE":
                raise EvidenceValidationError("feed errors must mark the feed unavailable")

    limits = payload["limits"]
    if not isinstance(limits, list) or not (1 <= len(limits) <= 20):
        raise EvidenceValidationError("limits must be a non-empty list")
    if not all(_is_nonempty_str(item, 500) for item in limits):
        raise EvidenceValidationError("each limit must be a non-empty string")


def run_vulnerable_fixture(**kwargs: Any) -> dict[str, Any]:
    return audit_manifest(DEFAULT_VULNERABLE_MANIFEST, "known-vulnerable-pyyaml-5.3.1", **kwargs)


def run_corrected_fixture(**kwargs: Any) -> dict[str, Any]:
    return audit_manifest(DEFAULT_CORRECTED_MANIFEST, "corrected-pyyaml-6.0.2", **kwargs)


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="ai_spm_testbed.dependency_security")
    parser.add_argument("--manifest", default=str(DEFAULT_VULNERABLE_MANIFEST))
    parser.add_argument("--label", default="known-vulnerable-pyyaml-5.3.1")
    parser.add_argument(
        "--basis",
        choices=[BASIS_LIVE, BASIS_UNIT_FIXTURE],
        default=BASIS_LIVE,
        help="LIVE for a real scanner run; UNIT_FIXTURE for deterministic tests",
    )
    parser.add_argument("--scanner", default=None)
    parser.add_argument("--corrected", action="store_true", help="Audit the corrected counterpart")
    args = parser.parse_args(argv)

    if args.corrected:
        evidence = run_corrected_fixture(basis=args.basis, scanner_path=args.scanner)
    elif args.manifest and args.label:
        evidence = audit_manifest(
            args.manifest,
            args.label,
            basis=args.basis,
            scanner_path=args.scanner,
        )
    else:  # pragma: no cover
        parser.error("--manifest and --label are required together")

    print(json.dumps(evidence, indent=2))
    return 1 if evidence["execution_status"] == "ERROR" else 0


if __name__ == "__main__":
    raise SystemExit(main())
