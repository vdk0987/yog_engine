#!/usr/bin/env python3
"""Prints live-run invariants; it must never execute tools or contact providers."""
from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path

from rich.console import Console

from .run_invariants import RunReport, Stage, check_run

__all__ = ["RunReport", "check_run", "main"]


def main(arguments: Sequence[str] | None = None) -> int:
    """Prints a redacted invariant report and returns nonzero on any failure."""
    parser = argparse.ArgumentParser(description="Check a Hotfix Friday event log.")
    parser.add_argument("events", type=Path, help="Event JSONL path inside sandbox_runtime.")
    parser.add_argument(
        "--stage",
        choices=("scout", "scout-fixer", "full"),
        default="full",
        help="Scene stage the event log is expected to contain.",
    )
    options = parser.parse_args(arguments)
    report = check_run(options.events, stage=options.stage)
    console = Console()
    _print_report(report, console)
    return 0 if report.passed else 1


def _print_report(report: RunReport, console: Console) -> None:
    for check in report.checks:
        status = "PASS" if check.passed else "FAIL"
        console.print(f"{status}: {check.name} - {check.detail}")
    for item in report.not_observed:
        console.print(f"NOT EXERCISED: {item}")


if __name__ == "__main__":
    raise SystemExit(main())
