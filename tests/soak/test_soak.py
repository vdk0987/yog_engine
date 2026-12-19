"""Short soak run in CI: correctness, chain integrity, bounded memory."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tests" / "integration"))

from _rss import current_rss_bytes  # noqa: E402
from _support import find_yogc  # noqa: E402
from soak import SOAK_POLICY, _make_gateway, run_soak  # noqa: E402


@pytest.fixture(scope="module")
def yogc():
    executable = find_yogc()
    if executable is None:
        pytest.skip("no usable yogc executable (build yog/ or set YOGC)")
    return executable


@pytest.fixture
def engine(tmp_path, yogc):
    from yog_platform.engine import YogcEngine

    policy = tmp_path / "soak.yog"
    policy.write_text(SOAK_POLICY, encoding="utf-8", newline="\n")
    instance = YogcEngine(yogc, str(policy))
    yield instance
    instance.close()


def test_the_rss_probe_reports_a_positive_number():
    value = current_rss_bytes()
    if value is None:
        pytest.skip("this platform cannot report resident memory")
    assert value > 0


def test_soak_keeps_decisions_stable_and_the_audit_chain_intact(tmp_path, engine):
    iterations = int(os.environ.get("YOG_SOAK_ITERATIONS", "300"))
    threads = int(os.environ.get("YOG_SOAK_THREADS", "4"))
    gateway, audit, ran = _make_gateway(engine, str(tmp_path / "audit.log"))

    report = run_soak(gateway, audit, iterations=iterations, threads=threads)

    assert report.mismatches == []
    assert report.audit_ok, report.audit_error
    assert report.ok, json.dumps(report.as_dict(), indent=2)
    assert report.calls == iterations
    assert report.executed > 0
    for status in ("ok", "denied", "approval_required"):
        assert report.statuses.get(status, 0) > 0, report.statuses
    assert len(ran) == report.executed + report.warmup_executed
    assert report.p99_ms is not None and report.p99_ms >= 0


def test_soak_reports_a_broken_audit_chain_as_a_failure(tmp_path, engine):
    gateway, audit, ran = _make_gateway(engine, str(tmp_path / "audit.log"))
    audit.append({"kind": "seed"})
    path = Path(audit.path)
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    records[0]["kind"] = "tampered"
    path.write_text("\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8")

    report = run_soak(gateway, audit, iterations=10, threads=1, warmup=0)

    assert not report.audit_ok
    assert report.audit_error and "modified" in report.audit_error
    assert not report.ok
