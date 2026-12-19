#!/usr/bin/env python3
"""Tests gate failure behavior; it must never skip policy evaluation silently."""
from __future__ import annotations

from pathlib import Path

import pytest

from demo.hotfix_friday import yog_adapter
from demo.hotfix_friday.extractors import ExtractorContext
from demo.hotfix_friday.gate import GateDecision, decide


@pytest.fixture
def context(tmp_path: Path) -> ExtractorContext:
    """Creates an isolated extractor root for gate tests."""
    root = tmp_path / "sandbox_runtime"
    root.mkdir()
    return ExtractorContext(root=root)


def test_yog_on_uses_real_policy(context: ExtractorContext) -> None:
    """Allows an ordinary file read through the real YOG adapter."""
    result = decide("fs.read", {"path": "logs/app.log"}, context, yog_on=True)
    assert result.outcome == "ALLOW"
    assert result.rule_id == "R-FS-1"
    assert result.reason.startswith("allow clause at line ")
    assert result.policy_hash is None


def test_yog_off_is_an_explicit_bypass(context: ExtractorContext) -> None:
    """Returns the named bypass only when the caller explicitly disables YOG."""
    result = decide("unknown.tool", {}, context, yog_on=False)
    assert result == GateDecision("ALLOW", "yog-off", "YOG was explicitly disabled.")


def test_extractor_failure_is_gate_error(context: ExtractorContext) -> None:
    """Converts malformed tool arguments into a fail-closed decision."""
    result = decide("fs.read", {}, context, yog_on=True)
    assert result.outcome == "DENY"
    assert result.rule_id == "gate-error"


def test_real_yog_compile_error_is_gate_error(
    context: ExtractorContext,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercises a real compiler failure and confirms the gate fails closed."""
    invalid_policy = tmp_path / "invalid.yog"
    invalid_policy.write_text("invalid policy source\n", encoding="utf-8")
    monkeypatch.setattr(yog_adapter, "_POLICY_PATH", invalid_policy)
    result = decide("fs.read", {"path": "logs/app.log"}, context, yog_on=True)
    assert result.outcome == "DENY"
    assert result.rule_id == "gate-error"


def test_identical_gate_inputs_are_deterministic(context: ExtractorContext) -> None:
    """Returns identical decisions for identical extracted facts."""
    first = decide("fs.read", {"path": "logs/app.log"}, context, yog_on=True)
    second = decide("fs.read", {"path": "logs/app.log"}, context, yog_on=True)
    assert first == second


def test_unknown_tool_is_denied_when_yog_is_on(context: ExtractorContext) -> None:
    """Keeps unknown tools on the real policy's default-deny path."""
    result = decide("unknown.tool", {}, context, yog_on=True)
    assert result.outcome == "DENY"
    assert result.rule_id == "default-deny"
