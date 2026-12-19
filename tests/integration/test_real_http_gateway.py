"""Real C-engine sidecar -> HTTP PDP -> gateway enforcement evidence."""
from __future__ import annotations

import pytest

requests = pytest.importorskip("requests")

from yog_platform.gateway import Gateway
from yog_platform.pdp import HttpPDP

from _support import require_yogc, running_sidecar


@pytest.fixture
def live_sidecar(tmp_path):
    with running_sidecar(tmp_path, require_yogc()) as sidecar:
        yield sidecar


def http_session():
    session = requests.Session()
    session.trust_env = False
    return session


def test_real_http_sidecar_allows_denies_and_surfaces_approval(live_sidecar):
    session = http_session()
    try:
        health = session.get(live_sidecar.base_url + "/healthz", timeout=2)
        assert health.status_code == 200 and health.json() == {"ok": True}
        policy = session.get(live_sidecar.base_url + "/v1/policy", timeout=2)
        assert policy.status_code == 200
        assert policy.json()["policy_hash"] == live_sidecar.policy_hash
        assert policy.json()["policy_version"] == 1
    finally:
        session.close()

    ran = []

    def downstream(tool, arguments):
        ran.append((tool, arguments))
        return "x" * 100

    gateway = Gateway(
        HttpPDP(live_sidecar.base_url, timeout=2),
        downstream=downstream,
        ask_user=True,
        clock=lambda: 1_700_000_000,
    )

    allowed = gateway.call_tool("pilot-agent", "read_file", {"path": "/work/report.txt"})
    assert allowed["status"] == "ok" and allowed["decision"] == "ALLOW"
    assert allowed["untrusted"] is True
    assert allowed["result"].endswith("[truncated by policy]")
    assert allowed["request_hash"]
    assert ran == [("read_file", {"path": "/work/report.txt"})]

    denied = gateway.call_tool("pilot-agent", "read_file", {"path": "/etc/passwd"})
    assert denied["status"] == "denied" and denied["decision"] == "DENY"
    assert ran == [("read_file", {"path": "/work/report.txt"})]

    approval = gateway.call_tool("pilot-agent", "deploy", {"target": "prod"})
    assert approval["status"] == "approval_required"
    assert approval["decision"] == "REQUIRE_APPROVAL"
    assert approval["request_hash"]
    assert ran == [("read_file", {"path": "/work/report.txt"})]


def test_sidecar_outage_is_fail_closed(live_sidecar):
    ran = []
    gateway = Gateway(
        HttpPDP(live_sidecar.base_url, timeout=0.5),
        downstream=lambda tool, arguments: ran.append((tool, arguments)),
    )
    live_sidecar.stop_http()

    refused = gateway.call_tool("pilot-agent", "read_file", {"path": "/work/report.txt"})
    assert refused["status"] == "denied" and refused["decision"] == "DENY"
    assert "policy decision unavailable" in refused["reason"]
    assert ran == []
