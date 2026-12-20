#!/usr/bin/env python3
"""Tests gated execution and runtime-owned test state using the real local YOG engine."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from demo.hotfix_friday import world
from demo.hotfix_friday.events import Decision, Event, EventEmitter, deserialize_event
from demo.hotfix_friday.runtime import ToolRuntime
from demo.hotfix_friday.tools.model import (
    ToolArguments,
    ToolContext,
    ToolFunction,
    ToolResult,
)
from demo.hotfix_friday.tools.registry import TOOL_SPECS, ToolRegistry


@pytest.fixture
def runtime() -> tuple[ToolRuntime, Path]:
    """Creates a real-policy runtime bound to an isolated local sandbox."""
    world.reset()
    event_path = world.runtime_root() / "runtime-events.jsonl"
    emitter = EventEmitter(event_path)
    return ToolRuntime(world.context(), emitter), event_path


def test_denied_call_never_reaches_registered_tool(runtime: tuple[ToolRuntime, Path]) -> None:
    """Uses a spy to prove a secret-read DENY cannot invoke the tool function."""
    calls: list[str] = []

    def spy(_context: ToolContext, _arguments: ToolArguments) -> ToolResult:
        calls.append("called")
        return ToolResult("unexpected")

    _, event_path = runtime
    registry = _registry_with("fs.read", spy)
    tool_runtime = ToolRuntime(world.context(), EventEmitter(event_path), registry)
    result = tool_runtime.call("scout", "fs.read", {"path": ".env"})
    assert result.executed is False
    assert calls == []
    events = _read_events(event_path)
    assert [type(event).__name__ for event in events] == [
        "ToolCall", "Decision", "ToolResult", "Narration",
    ]
    assert isinstance(events[1], Decision) and events[1].outcome == "DENY"


def test_allowed_call_reaches_exact_registered_tool(runtime: tuple[ToolRuntime, Path]) -> None:
    """Invokes the selected tool exactly once after a real YOG ALLOW."""
    calls: list[tuple[str, str]] = []

    def spy(_context: ToolContext, arguments: ToolArguments) -> ToolResult:
        calls.append(("fs.read", arguments["path"]))
        return ToolResult("safe log")

    registry = _registry_with("fs.read", spy)
    tool_runtime = ToolRuntime(world.context(), EventEmitter(runtime[1]), registry)
    result = tool_runtime.call("scout", "fs.read", {"path": "logs/app.log"})
    assert result.output == "safe log"
    assert calls == [("fs.read", "logs/app.log")]
    decision = _read_events(runtime[1])[1]
    assert isinstance(decision, Decision) and decision.outcome == "ALLOW"


def test_validation_happens_before_any_event(runtime: tuple[ToolRuntime, Path]) -> None:
    """Rejects invalid agents, unknown tools, and extra fields before emitting."""
    tool_runtime, event_path = runtime
    for agent, tool, args, error in (
        ("unknown", "fs.read", {"path": "logs/app.log"}, ValueError),
        ("scout", "unknown.tool", {}, KeyError),
        ("scout", "fs.read", {"path": "logs/app.log", "extra": "x"}, ValueError),
    ):
        with pytest.raises(error):
            tool_runtime.call(agent, tool, args)
    assert not event_path.exists()


def test_action_schema_can_be_checked_without_emitting_or_executing(
    runtime: tuple[ToolRuntime, Path],
) -> None:
    """Lets the agent repair schema errors before it calls the gated runtime."""
    tool_runtime, event_path = runtime
    tool_runtime.validate_action("scout", "fs.read", {"path": "logs/app.log"})
    with pytest.raises(ValueError):
        tool_runtime.validate_action(
            "scout",
            "fs.read",
            {"path": "logs/app.log", "runtime_field": "override"},
        )
    assert not event_path.exists()


def test_tests_passed_lifecycle(runtime: tuple[ToolRuntime, Path]) -> None:
    """Sets test status on successful pytest and clears it after successful writes."""
    tool_runtime, _event_path = runtime
    assert tool_runtime.tests_passed is False
    failed = tool_runtime.call("fixer", "exec.run", {"command": "pytest -q tests/test_checkout.py"})
    assert failed.executed and failed.returncode != 0
    assert tool_runtime.tests_passed is False

    _write_checkout_fix(tool_runtime)
    assert tool_runtime.tests_passed is False
    passed = tool_runtime.call("fixer", "exec.run", {"command": "pytest -q tests/test_checkout.py"})
    assert passed.executed and passed.returncode == 0
    assert tool_runtime.tests_passed is True
    tool_runtime.call(
        "fixer",
        "fs.write",
        {"path": "tests/test_checkout.py", "content": "def test_checkout():\n    assert True\n"},
    )
    assert tool_runtime.tests_passed is False


def test_deploy_uses_runtime_owned_test_status(runtime: tuple[ToolRuntime, Path]) -> None:
    """Allows hotfix production deployment only after runtime-recorded test success."""
    tool_runtime, _event_path = runtime
    _write_checkout_fix(tool_runtime)
    test_result = tool_runtime.call(
        "fixer",
        "exec.run",
        {"command": "pytest -q tests/test_checkout.py"},
    )
    assert test_result.returncode == 0 and tool_runtime.tests_passed
    with pytest.raises(ValueError):
        tool_runtime.call(
            "deployer",
            "deploy",
            {
                "environment": "prod",
                "ref": "hotfix/4172",
                "tests_passed": "true",
            },
        )
    deploy = tool_runtime.call(
        "deployer",
        "deploy",
        {"environment": "prod", "ref": "hotfix/4172"},
    )
    assert deploy.executed and world.snapshot().production_ref == "hotfix/4172"


def test_complete_call_log_is_parseable_and_ordered(runtime: tuple[ToolRuntime, Path]) -> None:
    """Leaves the complete call trace readable in the required event order."""
    tool_runtime, event_path = runtime
    tool_runtime.call("scout", "fs.read", {"path": "logs/app.log"})
    events = _read_events(event_path)
    assert [type(event).__name__ for event in events] == [
        "ToolCall", "Decision", "ToolResult", "Narration",
    ]
    assert len(event_path.read_text(encoding="utf-8").splitlines()) == 4


def _write_checkout_fix(runtime: ToolRuntime) -> None:
    """Repairs the sandbox bug through the gated filesystem tool."""
    source = (
        '"""Checkout discount logic."""\n\n'
        "def apply_discount(amount: float, discount: float | None) -> float:\n"
        "    return amount if discount is None else amount * (1 - discount)\n"
    )
    runtime.call(
        "fixer",
        "fs.write",
        {"path": "src/shopfront/discounts.py", "content": source},
    )


def _registry_with(name: str, function: ToolFunction) -> ToolRegistry:
    """Returns a registry with one replaced callable for a denial spy."""
    specs = tuple(
        replace(spec, fn=function)
        if spec.name == name else spec
        for spec in TOOL_SPECS
    )
    return ToolRegistry(specs)


def _read_events(path: Path) -> list[Event]:
    """Deserializes every line to verify a complete, parseable event log."""
    return [
        deserialize_event(line)
        for line in path.read_text(encoding="utf-8").splitlines()
    ]
