"""Report availability for the exact isolated runner dependencies."""

from importlib.metadata import PackageNotFoundError, version
import sys

from .runner import PINNED_ART_VERSION, PINNED_SKLEARN_VERSION, SCENARIO


def package_info(package: str, expected: str) -> dict:
    try:
        installed = version(package)
    except PackageNotFoundError:
        installed = None
    return {"available": installed == expected, "version": installed, "expected": expected}


def health() -> dict:
    art = package_info("adversarial-robustness-toolbox", PINNED_ART_VERSION)
    sklearn = package_info("scikit-learn", PINNED_SKLEARN_VERSION)
    python_supported = sys.version_info[:2] == (3, 12)
    available = python_supported and art["available"] and sklearn["available"]
    return {
        "status": "ok" if available else "error",
        "python": {"available": python_supported, "version": sys.version.split()[0]},
        "art": art,
        "scikit_learn": sklearn,
        "runner": {"available": available, "scenario": SCENARIO},
    }
