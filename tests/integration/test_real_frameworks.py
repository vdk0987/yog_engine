"""Real framework adapters exercised with their installed SDKs and the C engine."""
from __future__ import annotations

import asyncio
import json
import os

import pytest

pytest.importorskip("langchain_core")
from langchain_core.tools import StructuredTool

pytest.importorskip("agents")
from agents import function_tool
from agents.tool_context import ToolContext

from yog_platform.adapters.claude_sdk import make_pre_tool_use_hook
from yog_platform.adapters.langchain import guard_tool
from yog_platform.adapters.openai_agents import guard
from yog_platform.approvals import ApprovalManager
from yog_platform.gateway import Gateway

from _support import require_yogc, yogc_engine


@pytest.fixture
def gateway(tmp_path):
    with yogc_engine(tmp_path, require_yogc()) as engine:
        yield Gateway(
            engine,
            approvals=ApprovalManager(os.urandom(32)),
            clock=lambda: 1_700_000_000,
        )


def test_real_langchain_structured_tool_enforces_and_preserves_schema(gateway):
    calls = []

    def read_file(path: str) -> str:
        """Read a workspace report."""
        calls.append(path)
        return "x" * 100

    original = StructuredTool.from_function(read_file, description="Read a workspace report.")
    guarded = guard_tool(original, gateway, "pilot-agent")

    assert isinstance(guarded, StructuredTool)
    assert guarded.name == original.name == "read_file"
    assert guarded.description == original.description
    assert guarded.args_schema is original.args_schema
    assert guarded.args == original.args
    assert guarded.tool_call_schema.model_json_schema() == original.tool_call_schema.model_json_schema()

    allowed = guarded.invoke({"path": "/work/report.txt"})
    assert allowed.endswith("[truncated by policy]")
    denied = guarded.invoke({"path": "/etc/passwd"})
    assert denied.startswith("Blocked by policy")
    assert calls == ["/work/report.txt"]

    deployments = []

    def deploy(target: str) -> str:
        """Deploy a release."""
        deployments.append(target)
        return "deployed"

    guarded_deploy = guard_tool(
        StructuredTool.from_function(deploy, description="Deploy a release."),
        gateway,
        "pilot-agent",
    )
    approval = guarded_deploy.invoke({"target": "prod"})
    assert approval.startswith("Approval required") and "approval id" in approval
    assert deployments == []


def test_real_openai_agents_function_tool_enforces_and_preserves_schema(gateway):
    calls = []

    @function_tool
    @guard(gateway, "pilot-agent", as_text=True)
    def add(a: int, b: int = 1) -> int:
        """Add two integers."""
        calls.append((a, b))
        return a + b

    assert add.params_json_schema["properties"]["a"]["type"] == "integer"
    assert add.params_json_schema["properties"]["b"]["default"] == 1
    assert add.description == "Add two integers."

    async def invoke(tool, arguments):
        payload = json.dumps(arguments)
        context = ToolContext(
            context=None,
            tool_name=tool.name,
            tool_call_id="pilot-call",
            tool_arguments=payload,
        )
        return await tool.on_invoke_tool(context, payload)

    assert asyncio.run(invoke(add, {"a": 2, "b": 3})) == 5
    denied = asyncio.run(invoke(add, {"a": 1000, "b": 1}))
    assert denied.startswith("Blocked by policy")
    assert calls == [(2, 3)]

    deployments = []

    @function_tool
    @guard(gateway, "pilot-agent", as_text=True)
    def deploy(target: str) -> str:
        """Deploy a release."""
        deployments.append(target)
        return "deployed"

    approval = asyncio.run(invoke(deploy, {"target": "prod"}))
    assert approval.startswith("Approval required") and "approval id" in approval
    assert deployments == []


def test_real_claude_agent_sdk_hook_shape_and_decisions(gateway):
    """Exercise the adapter through the SDK's own HookMatcher/options types.

    No model is started: the SDK's hook contract is the thing under test, and
    the SDK validates that the callable and output shapes are the ones it will
    invoke in a real session.
    """
    claude_agent_sdk = pytest.importorskip("claude_agent_sdk")
    HookMatcher = claude_agent_sdk.HookMatcher
    ClaudeAgentOptions = claude_agent_sdk.ClaudeAgentOptions

    hook = make_pre_tool_use_hook(gateway)
    options = ClaudeAgentOptions(
        hooks={"PreToolUse": [HookMatcher(matcher=".*", hooks=[hook], timeout=5)]}
    )
    matcher = options.hooks["PreToolUse"][0]
    assert matcher.matcher == ".*"
    assert matcher.hooks == [hook]

    event = {
        "session_id": "pilot-session",
        "transcript_path": "/tmp/transcript.jsonl",
        "cwd": "/work",
        "permission_mode": "default",
        "agent_id": "agent",
        "agent_type": "main",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "tool-1",
    }

    allowed = asyncio.run(
        hook({**event, "tool_name": "read_file", "tool_input": {"path": "/work/report.txt"}}, "tool-1", None)
    )
    assert allowed == {}                       # ALLOW leaves Claude Code's own permission flow alone

    denied = asyncio.run(
        hook({**event, "tool_name": "read_file", "tool_input": {"path": "/etc/passwd"}}, "tool-1", None)
    )
    assert denied["hookSpecificOutput"]["hookEventName"] == "PreToolUse"
    assert denied["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "YOG policy" in denied["hookSpecificOutput"]["permissionDecisionReason"]

    approval = asyncio.run(
        hook({**event, "tool_name": "deploy", "tool_input": {"target": "prod"}}, "tool-1", None)
    )
    assert approval["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert "approval" in approval["hookSpecificOutput"]["permissionDecisionReason"]
