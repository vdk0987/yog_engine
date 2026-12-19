"""Determinism and replay: the same request must produce the same decision.

The claim in the README is that decisions are deterministic and replayable for
the same policy, state version and inputs.  This module exercises it against the
real C engine:

* the same request is evaluated 200 times on one engine, then once on each of
  five fresh engine processes;
* every ordering of three independently supplied facts produces the same
  decision, and a matching deny still wins;
* duplicate JSON keys are rejected rather than letting a later value win;
* audit fields are identical for identical inputs under a fixed clock;
* a golden digest of the whole corpus must match on every OS, so a change in
  decision, reason or obligations on one platform is caught in CI.

Every run must agree on the decision, the reason, and the names of the
obligations.  Skipped when no usable ``yogc`` exists.  Set ``YOGC`` to a path, or
build ``yog/build*/yogc``.  CI builds it.
"""
from __future__ import annotations

import glob
import hashlib
import itertools
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from yog_platform.audit import AuditLog, verify
from yog_platform.engine import YogcEngine
from yog_platform.gateway import Gateway

ROOT = Path(__file__).resolve().parents[2]
POLICY_PATH = ROOT / "examples" / "ai_guardrails" / "v2_gateway.yog"

FACT_POLICY = """version 2
input arg(text, any)
input role(text, text)
input team(text, text)
input clearance(text, int)

allow act(U, R):
    role(U, "admin")
    team(U, "eng")
    clearance(U, N)
    N >= 3

deny act(U, R):
    role(U, "banned")
"""

CORPUS = [
    ("agent-1", "read_file", {"path": "/workspace/notes.txt"}),
    ("agent-1", "read_file", {"path": "/etc/passwd"}),
    ("agent-1", "deploy", {"service": "payments"}),
    ("agent-1", "shell", {"command": "rm -rf /"}),
    ("agent-1", "sql_exec", {"query": "DROP TABLE users"}),
]

# Computed from the corpus below; a mismatch means a platform produced a
# different decision, reason or obligation set for the same input.
GOLDEN_DECISION_DIGEST = "4da1e64be2c94ec714c6389c34f92f6cffa30ad943392c0bb7a2e4c8978cda96"

sys.path.insert(0, str(Path(__file__).parent))
from test_gateway import TOOLS  # noqa: E402


def find_yogc():
    candidates = [os.environ.get("YOGC")] + sorted(
        glob.glob(str(ROOT / "yog" / "build*" / ("yogc.exe" if os.name == "nt" else "yogc")))
    )
    for path in candidates:
        if not path or not Path(path).exists():
            continue
        try:
            if subprocess.run([path, "--version"], capture_output=True, timeout=20).returncode == 0:
                return path
        except (OSError, subprocess.SubprocessError):
            continue
    return None


YOGC = find_yogc()
pytestmark = pytest.mark.skipif(YOGC is None, reason="no usable yogc executable (build yog/ or set YOGC)")


def _request(path: str) -> dict:
    gateway = Gateway(
        None,
        tools=TOOLS,
        env={"stage": "dev"},
        state_provider=lambda: {"version": 1, "values": {"deletes_last_10m": 0}},
        clock=lambda: 1_700_000_000,
    )
    return gateway.build_request("agent-1", "read_file", {"path": path})


def _key(result: dict) -> tuple:
    return (
        result.get("decision"),
        result.get("reason"),
        tuple(obligation["name"] for obligation in result.get("obligations", [])),
    )


@pytest.mark.parametrize("path", ["/workspace/notes.txt", "/etc/passwd"])
def test_same_request_same_decision_200_times(path):
    engine = YogcEngine(YOGC, str(POLICY_PATH))
    try:
        request = _request(path)
        keys = {_key(engine.check(request)) for _ in range(200)}
    finally:
        engine.close()
    assert len(keys) == 1, f"decision changed between runs: {keys}"


@pytest.mark.parametrize("path", ["/workspace/notes.txt", "/etc/passwd"])
def test_same_request_same_decision_across_engine_restarts(path):
    request = _request(path)
    baseline = None
    for _ in range(5):
        engine = YogcEngine(YOGC, str(POLICY_PATH))
        try:
            current = _key(engine.check(request))
        finally:
            engine.close()
        if baseline is None:
            baseline = current
        else:
            assert current == baseline, f"decision changed after restart: {current} != {baseline}"


def test_allow_and_deny_are_not_vacuous():
    """Guard against the replay tests passing because every decision is the same DENY."""
    allow = YogcEngine(YOGC, str(POLICY_PATH))
    try:
        assert _key(allow.check(_request("/workspace/notes.txt")))[0] == "ALLOW"
        assert _key(allow.check(_request("/etc/passwd")))[0] == "DENY"
    finally:
        allow.close()


def _fact_request(facts: list[dict]) -> dict:
    return {"actor": "alice", "action": "act", "resource": "r", "facts": facts}


def test_shuffled_fact_order_does_not_change_the_decision(tmp_path):
    policy = tmp_path / "facts.yog"
    policy.write_text(FACT_POLICY, encoding="utf-8")
    facts = [
        {"predicate": "role", "args": ["alice", "admin"]},
        {"predicate": "team", "args": ["alice", "eng"]},
        {"predicate": "clearance", "args": ["alice", 3]},
    ]
    engine = YogcEngine(YOGC, str(policy))
    try:
        baseline = None
        for order in itertools.permutations(facts):
            key = _key(engine.check(_fact_request(list(order))))
            if baseline is None:
                baseline = key
                assert key[0] == "ALLOW", "the shuffled-order test must not be vacuous"
            else:
                assert key == baseline, f"fact order changed the decision: {order} -> {key}"

        denied = _key(engine.check(_fact_request(
            [{"predicate": "role", "args": ["alice", "banned"]}] + facts)))
        assert denied[0] == "DENY", "a matching deny must still win regardless of fact order"
    finally:
        engine.close()


def test_duplicate_json_keys_are_rejected(tmp_path):
    """Duplicate keys must not let a later value silently win; the parser refuses them."""
    policy = tmp_path / "facts.yog"
    policy.write_text(FACT_POLICY, encoding="utf-8")
    request = tmp_path / "request.json"
    request.write_text(
        '{"actor":"alice","actor":"bob","action":"act","resource":"r",'
        '"facts":[{"predicate":"role","args":["alice","admin"]}]}',
        encoding="utf-8",
    )
    proc = subprocess.run([YOGC, "check-json", str(policy), str(request)],
                          capture_output=True, text=True, timeout=20)
    output = proc.stdout + proc.stderr
    assert proc.returncode != 0, output
    assert "duplicate object key" in output, output
    assert '"decision":"ALLOW"' not in proc.stdout, "a duplicate key must never yield ALLOW"


def test_audit_entries_are_stable_apart_from_the_chain(tmp_path):
    """Same audit fields and fixed clock -> identical records except seq/prev_hash/hash."""
    path = tmp_path / "audit.log"
    log = AuditLog(str(path), clock=lambda: 1_700_000_000)
    fields = {
        "kind": "gateway",
        "request_hash": "a" * 64,
        "status": "allowed",
        "decision": "ALLOW",
        "approver": None,
    }
    log.append(dict(fields))
    log.append(dict(fields))

    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    chain = {"seq", "prev_hash", "hash"}
    first, second = ({k: v for k, v in record.items() if k not in chain} for record in records)
    assert first == second
    assert first["ts"] == second["ts"] == 1_700_000_000
    assert records[0]["seq"] == 1 and records[1]["seq"] == 2
    assert records[1]["prev_hash"] == records[0]["hash"]
    assert verify(str(path)) == (2, records[1]["hash"])


def _corpus_digest(tmp_path: Path) -> str:
    rows: list[dict] = []
    gateway = Gateway(
        None,
        tools=TOOLS,
        env={"stage": "dev"},
        state_provider=lambda: {"version": 1, "values": {"deletes_last_10m": 0}},
        clock=lambda: 1_700_000_000,
    )
    engine = YogcEngine(YOGC, str(POLICY_PATH))
    try:
        for agent, tool, arguments in CORPUS:
            request = gateway.build_request(agent, tool, arguments)
            rows.append({"request": request, "result": _key(engine.check(request))})
    finally:
        engine.close()

    policy = tmp_path / "facts.yog"
    policy.write_text(FACT_POLICY, encoding="utf-8")
    facts = [
        {"predicate": "role", "args": ["alice", "admin"]},
        {"predicate": "team", "args": ["alice", "eng"]},
        {"predicate": "clearance", "args": ["alice", 3]},
    ]
    fact_engine = YogcEngine(YOGC, str(policy))
    try:
        for order in itertools.permutations(facts):
            request = _fact_request(list(order))
            rows.append({"request": request, "result": _key(fact_engine.check(request))})
    finally:
        fact_engine.close()

    canonical = json.dumps(rows, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def test_decision_output_hash_is_stable_across_platforms(tmp_path):
    """The committed digest is produced on Windows and re-computed on Linux/macOS in CI.

    A drift means the same policy and request produced a different decision, reason
    or obligation set on another OS, which would break the replay claim.
    """
    assert _corpus_digest(tmp_path) == GOLDEN_DECISION_DIGEST
