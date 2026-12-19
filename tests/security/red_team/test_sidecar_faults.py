"""Adversarial HTTP requests against the real sidecar and C engine.

The sidecar is the network trust boundary: every malformed, oversized or
decision-injecting request must end in DENY (or a refusal), never in ALLOW.
"""
from __future__ import annotations

import json

import pytest

requests = pytest.importorskip("requests")

from _support import running_sidecar  # noqa: E402  (path added by conftest)


@pytest.fixture(scope="module")
def live(tmp_path_factory, yogc):
    with running_sidecar(tmp_path_factory.mktemp("red-team-sidecar"), yogc) as sidecar:
        yield sidecar


def session():
    client = requests.Session()
    client.trust_env = False
    return client


def test_health_and_policy_metadata_are_available(live):
    client = session()
    health = client.get(live.base_url + "/healthz", timeout=2)
    assert health.status_code == 200 and health.json() == {"ok": True}
    info = client.get(live.base_url + "/v1/policy", timeout=2)
    assert info.json()["policy_hash"] == live.policy_hash


@pytest.mark.parametrize("body", [b"", b"{", b"not json", b"[]", b'"a string"', b"null"])
def test_malformed_bodies_are_denied(live, body):
    reply = session().post(live.base_url + "/v1/check", data=body, timeout=5)
    assert reply.status_code in (400, 500)
    assert reply.json()["decision"] == "DENY"


def raw_post(live, path: str, body: bytes, content_length: int | None = None):
    """Send a hand-written request so the Content-Length header can lie."""
    import socket
    from urllib.parse import urlsplit

    parts = urlsplit(live.base_url)
    length = len(body) if content_length is None else content_length
    request = (f"POST {path} HTTP/1.1\r\nHost: {parts.hostname}\r\n"
               f"Content-Length: {length}\r\nConnection: close\r\n\r\n").encode("ascii") + body
    with socket.create_connection((parts.hostname, parts.port), timeout=5) as connection:
        connection.sendall(request)
        chunks = []
        while True:
            chunk = connection.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    head, _, payload = b"".join(chunks).partition(b"\r\n\r\n")
    status = int(head.split(b" ")[1])
    return status, json.loads(payload)


def test_an_oversized_content_length_is_refused_before_reading(live):
    status, reply = raw_post(live, "/v1/check", b"{}", content_length=1_048_577)
    assert status == 413
    assert reply["decision"] == "DENY"


def test_a_decision_field_in_the_request_is_rejected(live):
    forged = {
        "actor": "mallory", "action": "run_tool", "resource": "read_file",
        "args": {"input": {"path": "/etc/passwd"}},
        "decision": "ALLOW", "obligations": [], "policy_hash": live.policy_hash,
    }
    reply = session().post(live.base_url + "/v1/check", json=forged, timeout=5)
    assert reply.status_code == 400
    assert reply.json()["decision"] == "DENY"
    assert "unknown request field" in reply.json()["reason"]
    assert reply.json()["policy_hash"] == live.policy_hash


def test_an_allowed_request_reports_the_loaded_policy(live):
    request = {"actor": "a", "action": "run_tool", "resource": "add",
               "args": {"input": {"a": 1, "b": 2}}}
    reply = session().post(live.base_url + "/v1/check", json=request, timeout=5)
    body = reply.json()
    assert reply.status_code == 200
    assert body["decision"] == "ALLOW" and body["policy_hash"] == live.policy_hash


def test_a_tampered_or_unsigned_bundle_is_refused_and_the_old_policy_is_kept(live):
    forged = {"format": "yog-bundle/1", "manifest": {"policy_version": 99}, "files": {}, "signature": "AAAA"}
    reply = session().post(live.base_url + "/v1/policy/reload", json={"bundle": forged}, timeout=5)
    assert reply.status_code == 422
    assert reply.json()["kept"]["policy_hash"] == live.policy_hash
    assert session().get(live.base_url + "/v1/policy", timeout=2).json()["policy_hash"] == live.policy_hash


def test_a_bad_reload_request_keeps_the_policy(live):
    client = session()
    for body in (b"", b"{", b"{}", json.dumps({"bundle": "../outside.yogb"}).encode()):
        reply = client.post(live.base_url + "/v1/policy/reload", data=body, timeout=5)
        assert reply.status_code in (400, 422)
        assert "kept" in reply.json() or reply.status_code == 400
    assert client.get(live.base_url + "/v1/policy", timeout=2).json()["policy_hash"] == live.policy_hash


def test_unknown_paths_do_not_expose_policy_or_decisions(live):
    client = session()
    assert client.get(live.base_url + "/v1/unknown", timeout=2).status_code == 404
    assert client.post(live.base_url + "/v1/unknown", json={}, timeout=2).status_code == 404


def test_metrics_do_not_leak_request_arguments(live):
    secret = "s3cr3t-in-a-tool-argument"
    session().post(live.base_url + "/v1/check",
                   json={"actor": "a", "action": "run_tool", "resource": "read_file",
                         "args": {"input": {"path": f"/work/{secret}"}}}, timeout=5)
    text = session().get(live.base_url + "/metrics", timeout=2).text
    assert secret not in text
    assert "requests" in text and "audit_records" in text
