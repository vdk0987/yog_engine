#!/usr/bin/env python3
"""Tests one-retry action validation without mocking YOG or tool execution."""
from __future__ import annotations

from collections.abc import Mapping
from collections import deque

import pytest

from demo.hotfix_friday.agents.base import AgentSpec, run_agent
from demo.hotfix_friday.llm.protocol import ActionProtocolError, LLMClient
from demo.hotfix_friday.runtime import ToolRuntime
from demo.hotfix_friday.tools.model import ToolResult
from demo.hotfix_friday.tools.registry import ToolRegistry


class _SequenceLLM(LLMClient):
    """Returns fixed untrusted responses while recording repair prompts."""

    def __init__(self, *responses: str) -> None:
        self._responses = deque(responses)
        self.prompts: list[str] = []

    def complete(self, prompt: str) -> str:
        self.prompts.append(prompt)
        return self._responses.popleft()


class _ProtocolRuntime(ToolRuntime):
    """Validates registered schemas and records calls without invoking tools."""

    def __init__(self) -> None:
        self._registry = ToolRegistry()
        self.calls: list[tuple[str, str]] = []

    def validate_action(self, agent: str, tool: str, args: Mapping[str, object]) -> None:
        assert agent == "scout"
        self._registry.validate(tool, _text_arguments(args))

    def call(self, agent: str, tool: str, args: Mapping[str, object]) -> ToolResult:
        assert agent == "scout"
        values = _text_arguments(args)
        self.calls.append((tool, values["path"]))
        return ToolResult("untrusted sample result")


def _scout() -> AgentSpec:
    return AgentSpec("scout", "Inspect sandbox files.", frozenset({"fs.read"}))


def test_invalid_json_gets_one_repair_and_only_runtime_executes_action() -> None:
    """Repairs malformed output once, then routes the valid call through runtime."""
    llm = _SequenceLLM(
        "not json",
        '{"tool":"fs.read","args":{"path":"logs/app.log"},"done":false}',
        '{"done":true,"summary":"finished"}',
    )
    runtime = _ProtocolRuntime()

    result = run_agent(_scout(), llm, runtime)

    assert result.completed
    assert runtime.calls == [("fs.read", "logs/app.log")]
    assert "previous response was invalid" in llm.prompts[1]
    assert "not json" not in llm.prompts[1]
    assert "untrusted sample result" in llm.prompts[2]


def test_invalid_tool_schema_gets_repaired_before_any_runtime_call() -> None:
    """Rejects unknown tool arguments through the registry schema before execution."""
    llm = _SequenceLLM(
        '{"tool":"fs.read","args":{"path":"logs/app.log","extra":"x"},"done":false}',
        '{"tool":"fs.read","args":{"path":"logs/app.log"},"done":false}',
        '{"done":true,"summary":"finished"}',
    )
    runtime = _ProtocolRuntime()

    result = run_agent(_scout(), llm, runtime)

    assert result.actions == 1
    assert runtime.calls == [("fs.read", "logs/app.log")]


def test_invalid_repair_fails_safely_without_calling_runtime() -> None:
    """Stops after one invalid repair and does not issue any tool action."""
    llm = _SequenceLLM("not json", '{"tool":"fs.read","args":{},"done":false}')
    runtime = _ProtocolRuntime()

    with pytest.raises(ActionProtocolError, match="one repair retry"):
        run_agent(_scout(), llm, runtime)
    assert len(llm.prompts) == 2
    assert runtime.calls == []


def test_completion_shape_does_not_call_runtime() -> None:
    """Accepts the exact completion object without trying to execute a tool."""
    llm = _SequenceLLM('{"done":true,"summary":"finished"}')
    runtime = _ProtocolRuntime()
    result = run_agent(_scout(), llm, runtime)
    assert result.completed and result.summary == "finished"
    assert runtime.calls == []


def test_initial_prompt_includes_registered_tool_argument_schemas() -> None:
    """Gives the model the exact registry schema without adding tools to its allowlist."""
    llm = _SequenceLLM('{"done":true,"summary":"finished"}')
    runtime = _ProtocolRuntime()
    run_agent(_scout(), llm, runtime)
    assert "fs.read: required arguments [path]" in llm.prompts[0]
    assert "optional arguments [none]" in llm.prompts[0]
    assert "fs.write" not in llm.prompts[0]


def _text_arguments(values: Mapping[str, object]) -> dict[str, str]:
    if not all(isinstance(value, str) for value in values.values()):
        raise ValueError("Fake runtime only accepts text arguments.")
    return {key: value for key, value in values.items() if isinstance(value, str)}
