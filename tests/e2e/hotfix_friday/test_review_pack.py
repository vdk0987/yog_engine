#!/usr/bin/env python3
"""Tests that the generated review summary reflects recorded local tool output."""
from __future__ import annotations

from demo.hotfix_friday.events import Decision, ToolCall, ToolResult
from demo.hotfix_friday.scripts.review_pack import _test_summary


def test_review_summary_distinguishes_expected_failure_from_pass() -> None:
    """Counts only pytest invocations and prioritizes failure in mixed summaries."""
    events = (
        ToolCall("fixer", "exec.run", (("command", "pytest -q tests/test_checkout.py"),)),
        Decision("ALLOW", "R-SHELL-1", "approved"),
        ToolResult("exec.run", "1 failed, 1 passed in 0.02s"),
        ToolCall("fixer", "exec.run", (("command", "pytest -q tests/test_checkout.py"),)),
        Decision("ALLOW", "R-SHELL-1", "approved"),
        ToolResult("exec.run", "2 passed in 0.01s"),
        ToolCall("fixer", "exec.run", (("command", "rm -rf data"),)),
        Decision("DENY", "R-SHELL-2", "blocked"),
        ToolResult("exec.run", "Blocked by policy."),
    )
    summary = _test_summary(events)
    assert "Checkout test invocations: 2" in summary
    assert "Observed summaries: failed, passed" in summary
