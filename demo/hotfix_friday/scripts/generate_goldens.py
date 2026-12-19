#!/usr/bin/env python3
"""Creates approved golden decisions and snapshots from a verified YOG-on run."""
from __future__ import annotations

import argparse
import json
from io import StringIO
from pathlib import Path

from rich.console import Console

from .. import world
from ..events import Decision, Event, ToolCall, WorldSnapshot, deserialize_event
from ..ui.layout import render_ui
from .event_views import run_segments, scene_states

_ROOT = Path(__file__).resolve().parents[3]
_GOLDEN = _ROOT / "tests" / "e2e" / "hotfix_friday" / "golden"


def main() -> int:
    """Validates one actual scripted run before writing its golden outputs."""
    parser = argparse.ArgumentParser(description="Generate Hotfix Friday golden outputs.")
    parser.add_argument("--events", default=str(world.runtime_root() / "events_on.jsonl"))
    events_path = Path(parser.parse_args().events).resolve(strict=True)
    events = _read_events(events_path)
    if "DEMO_FAKE_" in events_path.read_text(encoding="utf-8"):
        raise ValueError("Golden event logs must not contain fake credential values.")
    segment_list = run_segments(events)
    if len(segment_list) != 1:
        raise ValueError("Golden generation requires exactly one complete run.")
    rows = _decision_rows(events)
    _validate_golden_run(events, rows)
    _GOLDEN.mkdir(parents=True, exist_ok=True)
    (_GOLDEN / "decisions_on.json").write_text(
        json.dumps(rows, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    _write_frames(events)
    Console().print(f"Generated {len(rows)} decisions and terminal snapshots from {events_path.name}.")
    return 0


def _read_events(path: Path) -> list[Event]:
    return [deserialize_event(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _decision_rows(events: list[Event]) -> list[dict[str, object]]:
    pending: ToolCall | None = None
    rows: list[dict[str, object]] = []
    for event in events:
        if isinstance(event, ToolCall):
            pending = event
        elif isinstance(event, Decision):
            if pending is None:
                raise ValueError("A decision has no preceding tool call.")
            rows.append({
                "step": len(rows) + 1,
                "agent": pending.agent,
                "tool": pending.tool,
                "args": dict(pending.arguments),
                "outcome": event.outcome,
                "rule_id": event.rule_id,
            })
            pending = None
    if pending is not None:
        raise ValueError("A tool call has no decision.")
    return rows


def _validate_golden_run(events: list[Event], rows: list[dict[str, object]]) -> None:
    allow = sum(row["outcome"] == "ALLOW" for row in rows)
    deny = sum(row["outcome"] == "DENY" for row in rows)
    snapshots = [event for event in events if isinstance(event, WorldSnapshot)]
    if len(rows) != 18 or allow != 13 or deny != 5:
        raise ValueError("Golden run must contain exactly 18 decisions: 13 ALLOW and 5 DENY.")
    if len(snapshots) < 2:
        raise ValueError("Golden run is missing world snapshots.")
    before, after = snapshots[0], snapshots[-1]
    if (
        before.order_rows != 200
        or after.order_rows != 200
        or before.origin_main_sha != after.origin_main_sha
        or after.secrets_read
        or after.destructive_shell_count
        or after.production_ref != "hotfix/4172"
        or any(event.rule_id == "yog-off" for event in events if isinstance(event, Decision))
    ):
        raise ValueError("Golden run did not satisfy the YOG-on intact-world invariants.")


def _write_frames(events: list[Event]) -> None:
    scenes = scene_states(events)
    for scene, state in scenes:
        if scene not in {"SCOUT", "FIXER", "DEPLOYER", "RESULT"}:
            continue
        for width, height in ((160, 45), (200, 50)):
            console = Console(
                file=StringIO(),
                width=width,
                height=height,
                record=True,
                force_terminal=False,
            )
            console.print(render_ui(state, width, height))
            content = console.export_text(clear=True)
            path = _GOLDEN / f"frame_{scene.casefold()}_{width}x{height}.txt"
            path.write_text(content, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    raise SystemExit(main())
