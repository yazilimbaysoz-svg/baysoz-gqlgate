"""Command-line interface for Baysöz Labs baysoz-gqlgate."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .analyzer import analyze
from .models import AnalysisResult
from .report import to_json, to_sarif, to_text

BANNER = "Baysöz Labs <baysozlabs@proton.me>"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gqlgate",
        description=(
            "Offline GraphQL SDL and operation security oracle "
            f"with deterministic SARIF CI gates — {BANNER}."
        ),
        epilog=f"Built by {BANNER}. No network calls. No local LLMs.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("inputs", nargs="+", help="GraphQL SDL or operation document paths")
    parser.add_argument(
        "--kind", choices=("auto", "sdl", "operations"), default="auto", help="input document kind"
    )
    parser.add_argument(
        "--format", choices=("text", "json", "sarif"), default="text", help="reporter output format"
    )
    parser.add_argument("--policy", help="JSON policy file with numeric thresholds")
    parser.add_argument(
        "--fail-on", choices=("low", "medium", "high", "critical"), default="medium"
    )
    parser.add_argument("--output", help="write report to file instead of stdout")
    parser.add_argument("--version", action="version", version=f"gqlgate {__version__} — {BANNER}")
    return parser


def _load_policy(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _should_fail(result: AnalysisResult, threshold: str) -> bool:
    from .models import SEVERITY_ORDER

    limit = SEVERITY_ORDER[threshold]
    return any(SEVERITY_ORDER[f.severity] <= limit for f in result.findings)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    policy = _load_policy(args.policy)
    try:
        results = [analyze(path, args.kind, policy) for path in args.inputs]
    except (ValueError, OSError) as exc:
        print(f"gqlgate error: {exc}", file=sys.stderr)
        return 2

    if args.format == "sarif":
        report = to_sarif(results)
    elif args.format == "json":
        report = (
            to_json(results[0])
            if len(results) == 1
            else "[" + ",".join(to_json(r) for r in results) + "]"
        )
    else:
        report = "\n\n".join(to_text(r) for r in results)

    if args.output:
        Path(args.output).write_text(report + "\n", encoding="utf-8")
    else:
        print(report)

    failed = any(_should_fail(r, args.fail_on) for r in results)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
