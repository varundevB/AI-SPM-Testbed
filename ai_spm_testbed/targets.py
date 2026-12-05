"""Target catalogue with explicit availability."""

from __future__ import annotations

from typing import Any

from .health import health


def targets() -> dict[str, Any]:
    h = health()
    art_available = h["runner"]["available"]
    return {
        "targets": [
            {
                "id": "art-iris-fixed-variation-v1",
                "name": "ART Iris controlled input variation",
                "framework": "art",
                "framework_version": "1.20.1",
                "type": "ml-classifier",
                "assessment_mode": "BLACK_BOX",
                "available": art_available,
                "reason": None if art_available else "Python 3.12 and the pinned ART and scikit-learn packages are required",
            },
            {
                "id": "owasp-aivp",
                "name": "OWASP AI Vulnerabilities Playground",
                "revision": "9e5565e134454c6382cbaea36ae3cb8817ec2fe3",
                "license": "MIT",
                "type": "application-target",
                "backend": "local Ollama",
                "available": False,
                "reason": (
                    "Upstream requires 16 GB RAM and 10 GB free disk; "
                    "this host has 8 GB RAM and about 9 GB free; "
                    "no local Ollama or inference keys are available"
                ),
            },
        ]
    }
