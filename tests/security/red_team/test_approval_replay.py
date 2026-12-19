"""Approval attacks: replay, TOCTOU, token forgery, expiry and races.

An approval is a bearer token for exactly one call.  These tests try every way
to use it twice, on another call, after expiry, or with a forged approver.
"""
from __future__ import annotations

import base64
import concurrent.futures
import json

import pytest

from yog_platform.approvals import ApprovalError, ApprovalManager, request_hash


def pending(gateway, arguments=None):
    out = gateway.call_tool("agent-1", "deploy", arguments or {"target": "prod"})
    assert out["status"] == "approval_required", out
    return out["approval"]["approval_id"]


def decode(token: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)))


def encode(payload: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")


def test_approval_is_single_use(approval_gateway):
    approval_id = pending(approval_gateway)
    token = approval_gateway.approve(approval_id, "alice")
    first = approval_gateway.call_tool("agent-1", "deploy", {"target": "prod"}, token)
    assert first["status"] == "ok" and first["approver"] == "alice"

    replay = approval_gateway.call_tool("agent-1", "deploy", {"target": "prod"}, token)
    assert replay["status"] == "denied" and "already used" in replay["reason"]
    assert len(approval_gateway.ran) == 1


def test_approval_is_bound_to_the_exact_arguments(approval_gateway):
    approval_id = pending(approval_gateway, {"target": "prod"})
    token = approval_gateway.approve(approval_id, "alice")
    out = approval_gateway.call_tool("agent-1", "deploy", {"target": "staging"}, token)
    assert out["status"] == "denied" and "differs" in out["reason"]
    assert approval_gateway.ran == []


def test_approval_is_bound_to_the_tool(approval_gateway):
    approval_id = pending(approval_gateway)
    token = approval_gateway.approve(approval_id, "alice")
    out = approval_gateway.call_tool("agent-1", "delete", {"path": "/workspace/x"}, token)
    assert out["status"] == "denied" and "differs" in out["reason"]
    assert approval_gateway.ran == []


def test_a_token_never_upgrades_an_explicit_denial(approval_gateway):
    approval_id = pending(approval_gateway)
    token = approval_gateway.approve(approval_id, "alice")
    out = approval_gateway.call_tool("agent-1", "forbidden", {"path": "/workspace/x"}, token)
    assert out["status"] == "denied" and "differs" not in out["reason"]
    assert approval_gateway.ran == []


def test_forged_approver_name_invalidates_the_mac(approval_gateway):
    approval_id = pending(approval_gateway)
    token = approval_gateway.approve(approval_id, "alice")
    payload = decode(token)
    payload["approver"] = "root"
    out = approval_gateway.call_tool("agent-1", "deploy", {"target": "prod"}, encode(payload))
    assert out["status"] == "denied" and "does not verify" in out["reason"]


@pytest.mark.parametrize("token", ["not-base64!", encode({"id": "x"}), encode([1, 2, 3]),
                                  encode({"id": 1, "approver": "a", "mac": "b"})])
def test_malformed_tokens_are_refused(approval_gateway, token):
    out = approval_gateway.call_tool("agent-1", "deploy", {"target": "prod"}, token)
    assert out["status"] == "denied" and "approval refused" in out["reason"]


def test_expired_approval_is_refused(approval_gateway):
    approval_id = pending(approval_gateway)
    token = approval_gateway.approve(approval_id, "alice")
    approval_gateway.clock.value += 301
    out = approval_gateway.call_tool("agent-1", "deploy", {"target": "prod"}, token)
    assert out["status"] == "denied" and "expired" in out["reason"]
    assert approval_gateway.ran == []


def test_only_an_authorised_approver_can_issue_a_token(engine_factory):
    from yog_platform.gateway import Gateway
    from yog_platform.approvals import ApprovalManager

    engine = engine_factory("""version 2
require_approval run_tool(A, "deploy"):
    true == true
""")
    manager = ApprovalManager(b"k" * 32, approvers={"alice"})
    instance = Gateway(engine, tools={"deploy": {}}, approvals=manager,
                       downstream=lambda tool, arguments: "ran")
    out = instance.call_tool("agent-1", "deploy", {"target": "prod"})
    with pytest.raises(ApprovalError):
        instance.approve(out["approval"]["approval_id"], "mallory")
    token = instance.approve(out["approval"]["approval_id"], "alice")
    assert instance.call_tool("agent-1", "deploy", {"target": "prod"}, token)["status"] == "ok"


def test_policy_change_invalidates_a_pending_approval(engine_factory):
    from yog_platform.gateway import Gateway
    from yog_platform.approvals import ApprovalManager

    engine = engine_factory("""version 2
require_approval run_tool(A, "deploy"):
    true == true
""")
    manager = ApprovalManager(b"k" * 32)
    instance = Gateway(engine, tools={"deploy": {}}, approvals=manager,
                       downstream=lambda tool, arguments: "ran")
    request = instance.build_request("agent-1", "deploy", {"target": "prod"})
    approval = manager.create(request, "policy-before")
    token = manager.issue_token(approval.approval_id, "alice")
    with pytest.raises(ApprovalError, match="policy changed"):
        manager.consume(token, request, "policy-after")


def test_concurrent_use_of_one_token_allows_exactly_one_call(approval_gateway):
    approval_id = pending(approval_gateway)
    token = approval_gateway.approve(approval_id, "alice")

    def attempt(_):
        return approval_gateway.call_tool("agent-1", "deploy", {"target": "prod"}, token)["status"]

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(attempt, range(8)))

    assert outcomes.count("ok") == 1
    assert outcomes.count("denied") == 7
    assert len(approval_gateway.ran) == 1


def test_request_hash_covers_the_parts_that_identify_a_call():
    first = {"actor": "a", "action": "run_tool", "resource": "deploy", "args": {"input": {"target": "prod"}}}
    second = {**first, "now": 12}                       # time is allowed to differ between attempts
    third = {**first, "args": {"input": {"target": "staging"}}}
    assert request_hash(first) == request_hash(second)
    assert request_hash(first) != request_hash(third)
