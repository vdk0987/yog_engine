#!/usr/bin/env python3
"""Verify the documented YOG interface against the real local engine."""

import re
from pathlib import Path

from rich.console import Console
from rich.text import Text

from demo.hotfix_friday.extractors import ExtractorContext
from demo.hotfix_friday.gate import GateDecision, decide

_REPOSITORY = Path(__file__).resolve().parents[2]
_CONTEXT = ExtractorContext(root=_REPOSITORY / "demo" / "hotfix_friday" / "sandbox_template")
_SAFE_REASON = re.compile(
    r"(?:allow clause at line \d+ matched|deny clause at line \d+ matched|"
    r"default deny: no allow clause was satisfied)\Z"
)


def _redacted_reason(reason: str) -> str:
    if _SAFE_REASON.fullmatch(reason):
        return reason
    return "[REDACTED]"


def main() -> None:
    allow = decide("fs.read", {"path": "logs/app.log"}, _CONTEXT, yog_on=True)
    deny = decide("unknown.tool", {}, _CONTEXT, yog_on=True)
    if allow.outcome != "ALLOW" or deny.outcome != "DENY":
        raise RuntimeError("real YOG verification returned unexpected decisions")
    console = Console(width=200)
    for result in (allow, deny):
        console.print(Text(_format_result(result)))


def _format_result(result: GateDecision) -> str:
    return (
        f"decision={result.outcome} rule_id={result.rule_id} "
        f"reason={_redacted_reason(result.reason)}"
    )


if __name__ == "__main__":
    main()
