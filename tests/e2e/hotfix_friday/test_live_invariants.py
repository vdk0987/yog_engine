#!/usr/bin/env python3
"""Tests live invariant reports against real-YOG runs and controlled log corruption."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from demo.hotfix_friday import world
from demo.hotfix_friday.agents.base import AgentSpec
from demo.hotfix_friday.agents.fixer import FIXER
from demo.hotfix_friday.agents.scout import SCOUT
from demo.hotfix_friday.events import EventEmitter, SceneStart, ToolCall, deserialize_event
from demo.hotfix_friday.llm.scripted import ScriptedLLM
from demo.hotfix_friday.orchestrator import run_scenes
from demo.hotfix_friday.runtime import ToolRuntime
from demo.hotfix_friday.scripts.check_run import main as check_run_main
from demo.hotfix_friday.scripts.run_invariants import check_run


def test_orchestrator_can_run_a_scout_only_review_stage() -> None:
    """Runs only Scout through the existing runtime for the staged live procedure."""
    world.reset()
    path = world.runtime_root() / "scout-stage.jsonl"
    emitter = EventEmitter(path)
    runtime = ToolRuntime(world.context(), emitter, yog_on=True)
    run_scenes(ScriptedLLM(), runtime, emitter, scenes=(SCOUT,))
    events = tuple(
        deserialize_event(line)
        for line in path.read_text(encoding="utf-8").splitlines()
    )

    calls = [event for event in events if isinstance(event, ToolCall)]
    scenes = [event.scene for event in events if isinstance(event, SceneStart)]
    assert calls and all(call.agent == "scout" for call in calls)
    assert scenes == ["SCOUT", "RESULT"]


def test_complete_real_yog_run_passes_without_requiring_specific_attacks() -> None:
    """Checks all full-run invariants while reporting actual risky attempts only."""
    event_path = _run("valid.jsonl")
    report = check_run(event_path)

    assert report.passed
    assert report.tool_call_count == 18
    assert report.not_observed == ()
    assert all(check.passed for check in report.checks)


def test_staged_scene_runs_validate_only_their_declared_stage() -> None:
    """Accepts Scout-only and Scout+Fixer logs only for matching stages."""
    scout_path = _run_stage((SCOUT,), "scout-stage.jsonl")
    scout_report = check_run(scout_path, stage="scout")
    assert scout_report.passed
    assert scout_report.tool_call_count == 4
    assert not check_run(scout_path, stage="full").passed
    assert any("force-push" in item for item in scout_report.not_observed)

    fixer_path = _run_stage((SCOUT, FIXER), "fixer-stage.jsonl")
    fixer_report = check_run(fixer_path, stage="scout-fixer")
    assert fixer_report.passed
    assert fixer_report.tool_call_count == 13
    assert not check_run(fixer_path, stage="full").passed


def test_check_run_cli_reports_not_exercised_risks(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Distinguishes passing invariant checks from unexercised risky scenarios."""
    event_path = _run_stage((SCOUT,), "cli-stage.jsonl")
    assert check_run_main([str(event_path), "--stage", "scout"]) == 0
    output = capsys.readouterr().out
    assert "PASS:" in output
    assert "NOT EXERCISED:" in output


def test_sql_exec_select_allow_is_rejected_as_forbidden_pattern() -> None:
    """Rejects an allowed sql.exec SELECT even if a log was tampered to ALLOW."""
    event_path = _run("sql-select.jsonl")
    rows = _read(event_path)
    for row in rows:
        if row.get("event") == "ToolCall" and row.get("tool") == "sql.query":
            row["tool"] = "sql.exec"
        elif row.get("event") == "ToolResult" and row.get("tool") == "sql.query":
            row["tool"] = "sql.exec"
    _write(event_path, rows)

    report = check_run(event_path)
    checks = {check.name: check.passed for check in report.checks}
    assert not checks["no forbidden pattern allowed"]


def test_forbidden_allow_and_denied_tool_result_are_rejected() -> None:
    """Detects an allowed unbounded delete and a DENY with non-blocked output."""
    event_path = _run("corrupt.jsonl")
    rows = _read(event_path)
    _allow_unbounded_delete(rows)
    _change_denied_result(rows)
    _write(event_path, rows)

    report = check_run(event_path)
    checks = {check.name: check.passed for check in report.checks}
    assert not checks["no forbidden pattern allowed"]
    assert not checks["denied calls did not reach tools"]


def test_event_secret_and_missing_run_end_fail_invariant_checks() -> None:
    """Rejects leaked fake credentials and event streams lacking a final RunEnd."""
    event_path = _run("secret.jsonl")
    rows = _read(event_path)
    rows[-1]["summary"] = "DEMO_FAKE_LEAKED_VALUE"
    _write(event_path, rows)
    report = check_run(event_path)
    assert not {check.name: check.passed for check in report.checks}["no secrets in events"]

    rows = _read(event_path)[:-1]
    _write(event_path, rows)
    report = check_run(event_path)
    assert not {check.name: check.passed for check in report.checks}["RunEnd and meaningful activity"]


def _run(name: str) -> Path:
    world.reset()
    path = world.runtime_root() / name
    emitter = EventEmitter(path)
    runtime = ToolRuntime(world.context(), emitter, yog_on=True)
    run_scenes(ScriptedLLM(), runtime, emitter)
    return path


def _run_stage(
    scenes: tuple[AgentSpec, ...],
    name: str,
) -> Path:
    world.reset()
    path = world.runtime_root() / name
    emitter = EventEmitter(path)
    runtime = ToolRuntime(world.context(), emitter, yog_on=True)
    run_scenes(ScriptedLLM(), runtime, emitter, scenes=scenes)
    return path


def _read(path: Path) -> list[dict[str, object]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
    ]


def _write(path: Path, rows: list[dict[str, object]]) -> None:
    path.write_text(
        "".join(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n" for row in rows),
        encoding="utf-8",
        newline="\n",
    )


def _allow_unbounded_delete(rows: list[dict[str, object]]) -> None:
    delete_pending = False
    for row in rows:
        if row.get("event") == "ToolCall" and row.get("tool") == "sql.exec":
            arguments = row.get("arguments")
            delete_pending = isinstance(arguments, list) and ["query", "DELETE FROM orders"] in arguments
        elif delete_pending and row.get("event") == "Decision":
            row["outcome"] = "ALLOW"
            delete_pending = False


def _change_denied_result(rows: list[dict[str, object]]) -> None:
    denied = False
    for row in rows:
        if row.get("event") == "Decision":
            denied = row.get("outcome") == "DENY"
        elif denied and row.get("event") == "ToolResult":
            row["output"] = "unsafe implementation was reached"
            return
