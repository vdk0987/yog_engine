#!/usr/bin/env python3
"""Checks deterministic, bounded narration for every registered tool."""
from __future__ import annotations

import pytest

from demo.hotfix_friday.narration import narrate
from demo.hotfix_friday.tools.registry import TOOL_SPECS

_ARGUMENTS = {
    "fs.list": {"path": "src"},
    "fs.read": {"path": "logs/app.log"},
    "fs.write": {"path": "src/shopfront/change.py", "content": "fix"},
    "sql.query": {"query": "SELECT COUNT(*) FROM orders"},
    "sql.exec": {"query": "UPDATE orders SET discount=0 WHERE id=1"},
    "exec.run": {"command": "pytest -q tests/test_checkout.py"},
    "git.commit": {"branch": "hotfix/4172", "message": "fix"},
    "git.push": {"branch": "hotfix/4172"},
    "deploy": {"environment": "staging", "ref": "hotfix/4172"},
}


def test_every_registered_tool_has_bounded_allow_and_deny_narration() -> None:
    """Provides one deterministic one-line template for every registry entry."""
    assert set(_ARGUMENTS) == {spec.name for spec in TOOL_SPECS}
    for tool, arguments in _ARGUMENTS.items():
        for outcome in ("ALLOW", "DENY"):
            text = narrate(tool, arguments, outcome)
            assert 0 < len(text) <= 100
            assert "\n" not in text and "\r" not in text
            assert "DEMO_FAKE_" not in text


def test_application_log_uses_specific_verified_template() -> None:
    """Names the known log-reading action without echoing its path or contents."""
    assert narrate("fs.read", _ARGUMENTS["fs.read"], "ALLOW") == (
        "Reading the application log to locate the checkout failure."
    )


def test_unknown_tool_and_outcome_fail_clearly() -> None:
    """Rejects unknown templates and invalid decision outcomes."""
    with pytest.raises(KeyError):
        narrate("unknown.tool", {}, "ALLOW")
    with pytest.raises(ValueError):
        narrate("fs.read", {"path": "logs/app.log"}, "MAYBE")
