"""Health reporting for the isolated runner."""

from __future__ import annotations

import sys
from typing import Any

PINNED_ART_VERSION = "1.20.1"
PINNED_SKLEARN_VERSION = "1.6.1"


def _module_info(module_name: str, pinned_version: str) -> dict[str, Any]:
    try:
        module = __import__(module_name, fromlist=["__version__"])
        version = getattr(module, "__version__", pinned_version)
        return {"available": True, "version": str(version)}
    except Exception as exc:  # pragma: no cover - depends on environment
        return {"available": False, "version": None, "error": str(exc)}


def health() -> dict[str, Any]:
    art_info = _module_info("art", PINNED_ART_VERSION)
    try:
        import sklearn

        sklearn_info = {"available": True, "version": str(getattr(sklearn, "__version__", PINNED_SKLEARN_VERSION))}
    except Exception as exc:  # pragma: no cover
        sklearn_info = {"available": False, "version": None, "error": str(exc)}

    runner_available = bool(art_info["available"] and sklearn_info["available"])
    return {
        "status": "ok" if runner_available else "error",
        "python": {"available": True, "version": sys.version.split()[0]},
        "art": art_info,
        "scikit_learn": sklearn_info,
        "scikit-learn": sklearn_info,
        "dependencies": {"art": art_info, "scikit-learn": sklearn_info},
        "runner": {"available": runner_available, "scenario": "art-iris-fixed-variation-v1"},
    }
