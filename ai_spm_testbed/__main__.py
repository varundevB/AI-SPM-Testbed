"""Command-line entry point: ``python -m ai_spm_testbed``."""

from __future__ import annotations

import argparse
import json
import sys

from .health import health
from .runner import run_art
from .targets import targets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ai_spm_testbed")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("run-art", help="Run the ART Iris controlled variation scenario")
    subparsers.add_parser("health", help="Report runner dependency availability")
    subparsers.add_parser("targets", help="List target availability")

    args = parser.parse_args(argv)
    if args.command == "run-art":
        result = run_art()
    elif args.command == "health":
        result = health()
    elif args.command == "targets":
        result = targets()
    else:  # pragma: no cover
        parser.error(f"unknown command: {args.command}")
        return 2

    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
