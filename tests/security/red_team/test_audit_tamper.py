"""Audit-log tampering: edit, delete, reorder, truncate, forge and fail closed."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from yog_platform import audit as audit_mod
from yog_platform.audit import AuditError, AuditLog, verify


def make_log(tmp_path, count=5):
    log = AuditLog(str(tmp_path / "audit.log"))
    for number in range(count):
        log.append({"kind": "test", "decision": "ALLOW" if number % 2 == 0 else "DENY", "n": number})
    return log


def lines(path):
    return Path(path).read_text(encoding="utf-8").splitlines()


def rewrite(path, records):
    Path(path).write_text("\n".join(json.dumps(record, sort_keys=True) for record in records) + "\n",
                          encoding="utf-8")


def test_a_fresh_chain_verifies_and_reports_its_head(tmp_path):
    log = make_log(tmp_path)
    count, last = verify(log.path)
    assert count == 5 and last == log.last_hash
    verify(log.path, expected_count=5, expected_last_hash=last)


def test_editing_one_field_breaks_the_chain(tmp_path):
    log = make_log(tmp_path)
    records = [json.loads(line) for line in lines(log.path)]
    records[2]["decision"] = "DENY"
    rewrite(log.path, records)
    with pytest.raises(AuditError, match="modified"):
        verify(log.path)


def test_deleting_a_record_is_detected(tmp_path):
    log = make_log(tmp_path)
    records = [json.loads(line) for line in lines(log.path)]
    del records[1]
    rewrite(log.path, records)
    with pytest.raises(AuditError):
        verify(log.path)


def test_reordering_records_is_detected(tmp_path):
    log = make_log(tmp_path)
    records = [json.loads(line) for line in lines(log.path)]
    records[1], records[2] = records[2], records[1]
    rewrite(log.path, records)
    with pytest.raises(AuditError, match="sequence|follow"):
        verify(log.path)


def test_appending_a_forged_record_is_detected(tmp_path):
    log = make_log(tmp_path)
    with open(log.path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"seq": 6, "prev_hash": "0" * 64, "hash": "0" * 64,
                                 "kind": "forged", "decision": "ALLOW"}) + "\n")
    with pytest.raises(AuditError):
        verify(log.path)


def test_truncating_the_tail_needs_an_external_checkpoint(tmp_path):
    log = make_log(tmp_path)
    good_count, good_last = verify(log.path)
    records = [json.loads(line) for line in lines(log.path)]
    rewrite(log.path, records[:-1])

    # The shorter chain is internally valid: that is the documented limit.
    assert verify(log.path)[0] == good_count - 1
    with pytest.raises(AuditError, match="truncated"):
        verify(log.path, expected_count=good_count)
    with pytest.raises(AuditError, match="last record"):
        verify(log.path, expected_last_hash=good_last)


def test_a_damaged_log_cannot_be_extended(tmp_path):
    log = make_log(tmp_path)
    records = [json.loads(line) for line in lines(log.path)]
    records[0]["decision"] = "DENY"
    rewrite(log.path, records)
    with pytest.raises(AuditError):
        AuditLog(log.path)


@pytest.mark.parametrize("line", ["", "not json", '{"seq": 1}'])
def test_malformed_lines_are_refused(tmp_path, line):
    path = tmp_path / "audit.log"
    path.write_text(line + "\n", encoding="utf-8")
    with pytest.raises(AuditError):
        verify(str(path))


def test_gateway_refuses_to_run_when_it_cannot_record(engine):
    class BrokenAudit:
        def append(self, fields):
            raise OSError("read-only filesystem")

    from yog_platform.gateway import Gateway

    instance = Gateway(engine, tools={"read_file": {}}, audit=BrokenAudit(),
                       downstream=lambda tool, arguments: "ran")
    out = instance.call_tool("a", "read_file", {"path": "/workspace/x"})
    assert out["status"] == "denied" and "not writable" in out["reason"]


def test_audit_records_do_not_store_raw_arguments(gateway):
    secret = "s3cr3t-path-token-do-not-log"
    out = gateway.call_tool("agent-1", "read_file", {"path": f"/workspace/{secret}"})
    assert out["status"] == "ok"
    text = open(gateway.audit_log.path, encoding="utf-8").read()
    assert secret not in text
    assert out["request_hash"] in text


def test_link_function_is_domain_separated():
    """A record cannot be moved to another chain by recomputing a bare hash."""
    body = {"seq": 1, "prev_hash": audit_mod.GENESIS, "kind": "x"}
    assert audit_mod._link(audit_mod.GENESIS, body) != audit_mod._link("1" * 64, body)
