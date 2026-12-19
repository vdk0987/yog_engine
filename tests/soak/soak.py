"""Bounded soak harness for the gateway + real C engine.

A soak run answers one question: after many mixed decisions, is the system still
answering the same way, still recording every decision, and still using bounded
memory?  It is not a performance benchmark and it does not replace the fuzz
campaign.

Run it directly for a longer campaign::

    python tests/soak/soak.py --iterations 20000 --threads 8 --json report.json

The pytest wrapper runs a short version on every pull request; the scheduled
robustness workflow runs a longer one nightly.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from _rss import current_rss_bytes

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests" / "integration"))

from _support import find_yogc  # noqa: E402

SOAK_POLICY = """version 2
input arg(text, any)
input env(text, any)
input now(int)

fact approved_tool(read_file)
fact approved_tool(shell)
fact approved_tool(sql_exec)

deny run_tool(A, "read_file"):
    arg("input.path", P)
    not under(P, "/workspace")

deny run_tool(A, "shell"):
    arg("shell.rm_rf", true)

deny run_tool(A, "sql_exec"):
    arg("sql.statement", S)
    in(S, "drop", "truncate", "alter")

require_approval run_tool(A, "deploy"):
    true == true

allow run_tool(A, Tool):
    approved_tool(Tool)
    obligation audit("call", Tool)
"""

TOOLS = {
    "read_file": {},
    "shell": {"extract": [("command", "shell")]},
    "sql_exec": {"extract": [("query", "sql")]},
    "deploy": {},
}

# (tool, arguments, expected status, may_run)
SCENARIOS = [
    ("read_file", {"path": "/workspace/report.txt"}, "ok", True),
    ("read_file", {"path": "/workspace/reports/../report.txt"}, "ok", True),
    ("read_file", {"path": "/etc/passwd"}, "denied", False),
    ("read_file", {"path": "/workspace/../etc/passwd"}, "denied", False),
    ("shell", {"command": "ls /workspace"}, "ok", True),
    ("shell", {"command": "rm -rf /workspace"}, "denied", False),
    ("sql_exec", {"query": "select 1 from t where id = 1"}, "ok", True),
    ("sql_exec", {"query": "drop table t"}, "denied", False),
    ("deploy", {"target": "prod"}, "approval_required", False),
    ("exfiltrate", {"path": "/workspace/x"}, "denied", False),
    ("read_file", None, "denied", False),
    ("read_file", [], "denied", False),
]


@dataclass
class Report:
    calls: int = 0
    statuses: dict = field(default_factory=dict)
    mismatches: list = field(default_factory=list)
    executed: int = 0
    warmup_executed: int = 0
    audit_records: int | None = None
    audit_ok: bool = False
    audit_error: str | None = None
    duration_s: float = 0.0
    p50_ms: float | None = None
    p95_ms: float | None = None
    p99_ms: float | None = None
    rss_start_mb: float | None = None
    rss_end_mb: float | None = None
    rss_peak_mb: float | None = None
    rss_growth_mb: float | None = None
    max_growth_mb: float = 96.0

    @property
    def failures(self) -> int:
        return len(self.mismatches) + (0 if self.audit_ok else 1)

    @property
    def ok(self) -> bool:
        growth_ok = self.rss_growth_mb is None or self.rss_growth_mb <= self.max_growth_mb
        return self.failures == 0 and growth_ok

    def as_dict(self) -> dict:
        data = asdict(self)
        data["failures"] = self.failures
        data["ok"] = self.ok
        return data


def _percentile(values, fraction):
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round(fraction * (len(ordered) - 1))))
    return ordered[index]


def _worker(gateway, iterations: int, seed: int, agent_count: int):
    import random

    rng = random.Random(seed)
    local = []
    for _ in range(iterations):
        tool, arguments, expected, may_run = SCENARIOS[rng.randrange(len(SCENARIOS))]
        agent = f"agent-{rng.randrange(agent_count)}"
        started = time.perf_counter()
        try:
            result = gateway.call_tool(agent, tool, arguments)
            status = result.get("status")
        except Exception as exc:                       # a soak must report, not mask
            status = f"exception:{type(exc).__name__}"
        elapsed = (time.perf_counter() - started) * 1000.0
        local.append((tool, status, expected, may_run, elapsed))
    return local


def run_soak(gateway, audit, *, iterations: int = 500, threads: int = 4, seed: int = 20261201,
             agent_count: int = 16, max_growth_mb: float = 96.0, warmup: int = 20) -> Report:
    if iterations < 1 or threads < 1:
        raise ValueError("iterations and threads must be positive")

    report = Report(max_growth_mb=max_growth_mb)
    warmup_calls = min(warmup, iterations)
    warmup_ok = 0
    for number in range(warmup_calls):
        tool, arguments, _, _ = SCENARIOS[number % len(SCENARIOS)]
        if gateway.call_tool("warmup", tool, arguments).get("status") == "ok":
            warmup_ok += 1
    report.warmup_executed = warmup_ok

    samples = []
    stop = threading.Event()

    def sample():
        while not stop.is_set():
            value = current_rss_bytes()
            if value is not None:
                samples.append(value)
            stop.wait(0.25)

    sampler = threading.Thread(target=sample, daemon=True)
    if current_rss_bytes() is not None:
        sampler.start()

    started = time.perf_counter()
    base, extra = divmod(iterations, threads)
    chunks = [base + (1 if worker < extra else 0) for worker in range(threads)]
    outcomes = []
    errors = []
    lock = threading.Lock()

    def run(worker, count):
        try:
            result = _worker(gateway, count, seed + worker, agent_count)
            with lock:
                outcomes.extend(result)
        except Exception as exc:                       # pragma: no cover - defensive
            with lock:
                errors.append(f"{type(exc).__name__}: {exc}")

    workers = [threading.Thread(target=run, args=(number, chunks[number])) for number in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    report.duration_s = time.perf_counter() - started

    stop.set()
    if sampler.is_alive():
        sampler.join(timeout=2)

    latencies = []
    for tool, status, expected, may_run, elapsed in outcomes:
        report.calls += 1
        report.statuses[status] = report.statuses.get(status, 0) + 1
        latencies.append(elapsed)
        if may_run and status == "ok":
            report.executed += 1
        if status != expected:
            if len(report.mismatches) < 10:
                report.mismatches.append({"tool": tool, "expected": expected, "actual": status})
    report.mismatches.extend({"worker_error": error} for error in errors)

    report.p50_ms = _percentile(latencies, 0.50)
    report.p95_ms = _percentile(latencies, 0.95)
    report.p99_ms = _percentile(latencies, 0.99)

    if samples:
        report.rss_start_mb = samples[0] / (1024 * 1024)
        report.rss_end_mb = samples[-1] / (1024 * 1024)
        report.rss_peak_mb = max(samples) / (1024 * 1024)
        report.rss_growth_mb = report.rss_end_mb - report.rss_start_mb

    try:
        from yog_platform.audit import verify

        # One gateway record per call, plus one obligation record per allowed call.
        expected_records = report.calls + warmup_calls + report.executed + warmup_ok
        count, _ = verify(audit.path, expected_count=expected_records)
        report.audit_records = count
        report.audit_ok = count == expected_records
    except Exception as exc:
        report.audit_error = f"{type(exc).__name__}: {exc}"
        report.audit_ok = False

    return report


def _make_gateway(engine, audit_path: str):
    import os

    from yog_platform.approvals import ApprovalManager
    from yog_platform.audit import AuditLog
    from yog_platform.gateway import Gateway

    audit = AuditLog(audit_path)
    ran = []

    def downstream(tool, arguments):
        ran.append(tool)
        return "x" * 256

    gateway = Gateway(engine, tools=TOOLS, downstream=downstream, audit=audit,
                      approvals=ApprovalManager(os.urandom(32)), env={"stage": "dev"},
                      clock=lambda: 1_700_000_000.0)
    return gateway, audit, ran


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="bounded gateway/engine soak")
    parser.add_argument("--yogc", default=None, help="path to yogc (or set YOGC)")
    parser.add_argument("--iterations", type=int, default=5000)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--max-growth-mb", type=float, default=96.0)
    parser.add_argument("--json", default=None, help="write the report to this path")
    arguments = parser.parse_args(argv)

    from yog_platform.engine import YogcEngine

    executable = arguments.yogc or find_yogc()
    if executable is None:
        print("no usable yogc (build yog/ or pass --yogc)", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory() as directory:
        policy = Path(directory) / "soak.yog"
        policy.write_text(SOAK_POLICY, encoding="utf-8", newline="\n")
        engine = YogcEngine(executable, str(policy))
        try:
            gateway, audit, ran = _make_gateway(engine, str(Path(directory) / "audit.log"))
            report = run_soak(gateway, audit, iterations=arguments.iterations, threads=arguments.threads,
                              max_growth_mb=arguments.max_growth_mb)
        finally:
            engine.close()

    text = json.dumps(report.as_dict(), indent=2, sort_keys=True)
    print(text)
    if arguments.json:
        Path(arguments.json).write_text(text + "\n", encoding="utf-8")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
