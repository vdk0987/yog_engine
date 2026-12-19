"""Official MCP Python SDK client/server interoperability through McpProxy."""
from __future__ import annotations

import json
import os
import sys
import textwrap
from datetime import timedelta
from pathlib import Path

import anyio
import pytest

pytest.importorskip("mcp")
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from yog_platform.approvals import ApprovalManager
from yog_platform.gateway import Gateway

from _support import POLICY, ROOT, require_yogc, write_policy

PROXY_RUNNER = """\
import os
import sys

from yog_platform.approvals import ApprovalManager
from yog_platform.engine import YogcEngine
from yog_platform.gateway import Gateway
from yog_platform.mcp_proxy import McpProxy

engine = YogcEngine(sys.argv[1], sys.argv[2])
gateway = Gateway(engine, approvals=ApprovalManager(os.urandom(32)))

def read_agent():
    return sys.stdin.readline() or None

def write_agent(line):
    sys.stdout.write(line + "\\n")
    sys.stdout.flush()

proxy = McpProxy(
    gateway,
    [sys.executable, sys.argv[3]],
    "pilot-agent",
    read_agent=read_agent,
    write_agent=write_agent,
)
try:
    raise SystemExit(proxy.run())
finally:
    engine.close()
"""

OFFICIAL_SERVER = """\
import json
import os

from mcp.server.fastmcp import FastMCP

server = FastMCP("yog-official-integration")


def record(name):
    with open(os.environ["YOG_MCP_CALL_LOG"], "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"name": name}) + "\\n")


@server.tool()
def read_file(path: str) -> str:
    record("read_file")
    return "x" * 1000


@server.tool()
def shell(command: str) -> str:
    record("shell")
    return "ran shell"


@server.tool()
def deploy(target: str) -> str:
    record("deploy")
    return "deployed " + target


if __name__ == "__main__":
    server.run(transport="stdio")
"""


@pytest.fixture
def mcp_processes(tmp_path):
    executable = require_yogc()
    policy = write_policy(tmp_path / "policy.yog", POLICY)
    runner = tmp_path / "proxy_runner.py"
    server = tmp_path / "official_server.py"
    runner.write_text(textwrap.dedent(PROXY_RUNNER), encoding="utf-8")
    server.write_text(textwrap.dedent(OFFICIAL_SERVER), encoding="utf-8")
    call_log = tmp_path / "server-calls.jsonl"
    env = dict(os.environ)
    env["YOG_MCP_CALL_LOG"] = str(call_log)
    env["PYTHONPATH"] = str(ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return executable, policy, runner, server, call_log, env


def test_official_mcp_sdk_stdio_interop(mcp_processes, tmp_path):
    executable, policy, runner, server, call_log, env = mcp_processes
    parameters = StdioServerParameters(
        command=sys.executable,
        args=[str(runner), executable, str(policy), str(server)],
        cwd=str(ROOT),
        env=env,
    )

    async def exercise():
        with (tmp_path / "mcp-stderr.log").open("w", encoding="utf-8") as errlog:
            with anyio.fail_after(45):
                async with stdio_client(parameters, errlog=errlog) as (read_stream, write_stream):
                    async with ClientSession(
                        read_stream,
                        write_stream,
                        read_timeout_seconds=timedelta(seconds=10),
                    ) as session:
                        initialized = await session.initialize()
                        assert initialized.serverInfo.name == "yog-official-integration"

                        listed = await session.list_tools()
                        assert {tool.name for tool in listed.tools} == {"read_file", "shell", "deploy"}

                        allowed = await session.call_tool(
                            "read_file",
                            {"path": "/work/report.txt"},
                            read_timeout_seconds=timedelta(seconds=10),
                        )
                        assert allowed.isError is False
                        assert allowed.content[0].text.endswith("[truncated by policy]")
                        assert len(allowed.content[0].text) < 60

                        denied = await session.call_tool(
                            "shell",
                            {"command": "rm -rf /"},
                            read_timeout_seconds=timedelta(seconds=10),
                        )
                        assert denied.isError is True
                        assert denied.content[0].text.startswith("Blocked by policy")

                        approval = await session.call_tool(
                            "deploy",
                            {"target": "prod"},
                            read_timeout_seconds=timedelta(seconds=10),
                        )
                        assert approval.isError is True
                        assert "Approval required" in approval.content[0].text
                        metadata = approval.structuredContent["yog"]
                        assert metadata["status"] == "approval_required"
                        assert len(metadata["approval_id"]) == 32
                        assert len(metadata["request_hash"]) == 64

    anyio.run(exercise)

    calls = [json.loads(line)["name"] for line in call_log.read_text(encoding="utf-8").splitlines()]
    assert calls == ["read_file"]
