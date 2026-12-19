"""Fixtures for the adversarial (red-team) suite.

Every decision here goes through the real C engine.  The suite is deliberately
separate from ``tests/platform``: those tests describe intended behaviour, this
one tries to break it from the attacker's side and names the attack in each test.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tests" / "integration"))

from _support import find_yogc  # noqa: E402

GATEWAY_POLICY = (ROOT / "examples" / "ai_guardrails" / "v2_gateway.yog").read_text(encoding="utf-8")

# Mirrors the gateway's real tool table: the extractor output is what the policy
# trusts, and `fetch_url` is the untrusted-content source.
TOOLS = {
    "read_file": {},
    "shell": {"extract": [("command", "shell")]},
    "sql_exec": {"extract": [("query", "sql")]},
    "http_request": {"extract": [("url", "http")]},
    "kubectl_apply": {"extract": [("manifest", "k8s")]},
    "fetch_url": {"extract": [("url", "http")], "taints_context": True},
}

APPROVAL_POLICY = """version 2
input arg(text, any)
input env(text, any)
input now(int)

require_approval run_tool(A, "deploy"):
    true == true

require_approval run_tool(A, "delete"):
    true == true

deny run_tool(A, "forbidden"):
    true == true

allow run_tool(A, "read_file"):
    true == true
"""


class Clock:
    def __init__(self, value: float = 1_700_000_000.0):
        self.value = value

    def __call__(self) -> float:
        return self.value


@pytest.fixture(scope="session")
def yogc() -> str:
    executable = find_yogc()
    if executable is None:
        pytest.skip("no usable yogc executable (build yog/ or set YOGC)")
    return executable


@pytest.fixture
def engine_factory(tmp_path, yogc):
    """Compile a policy per test with the real engine; close them all afterwards."""
    from yog_platform.engine import YogcEngine

    created = []

    def build(text: str):
        path = tmp_path / f"policy-{len(created)}.yog"
        path.write_text(text, encoding="utf-8", newline="\n")
        engine = YogcEngine(yogc, str(path))
        created.append(engine)
        return engine

    yield build
    for engine in created:
        engine.close()


@pytest.fixture
def engine(engine_factory):
    return engine_factory(GATEWAY_POLICY)


@pytest.fixture
def tools():
    return dict(TOOLS)


@pytest.fixture
def audit(tmp_path):
    from yog_platform.audit import AuditLog

    return AuditLog(str(tmp_path / "audit.log"))


@pytest.fixture
def gateway(engine, audit):
    from yog_platform.approvals import ApprovalManager
    from yog_platform.gateway import Gateway

    ran = []

    def downstream(tool, arguments):
        ran.append((tool, arguments))
        return f"output of {tool}"

    instance = Gateway(
        engine,
        tools=TOOLS,
        downstream=downstream,
        approvals=ApprovalManager(os.urandom(32), clock=Clock()),
        env={"stage": "dev"},
        audit=audit,
        clock=Clock(),
    )
    instance.ran = ran                       # type: ignore[attr-defined]
    instance.audit_log = audit               # type: ignore[attr-defined]
    return instance


@pytest.fixture
def approval_gateway(engine_factory):
    """A gateway whose only interesting policy is REQUIRE_APPROVAL for deploy."""
    from yog_platform.approvals import ApprovalManager
    from yog_platform.gateway import Gateway

    engine = engine_factory(APPROVAL_POLICY)
    clock = Clock()
    ran = []

    instance = Gateway(
        engine,
        tools={"deploy": {}, "delete": {}, "forbidden": {}, "read_file": {}},
        downstream=lambda tool, arguments: ran.append((tool, arguments)) or "ran",
        approvals=ApprovalManager(os.urandom(32), ttl=300.0, clock=clock),
        clock=clock,
    )
    instance.ran = ran                       # type: ignore[attr-defined]
    instance.clock = clock                   # type: ignore[attr-defined]
    return instance
