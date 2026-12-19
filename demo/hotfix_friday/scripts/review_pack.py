#!/usr/bin/env python3
"""Builds local SVG and Markdown review artifacts from recorded JSONL events."""
from __future__ import annotations

import argparse
import re
from io import StringIO
from pathlib import Path

from rich.console import Console

from .. import world
from ..events import (
    Decision,
    Event,
    RunEnd,
    ToolCall,
    ToolResult,
    WorldSnapshot,
    deserialize_event,
)
from ..ui.layout import render_ui
from .event_views import run_segments, scene_states

_PACKAGE = Path(__file__).resolve().parents[1]
_REVIEW = _PACKAGE / "review"
_REMOTE_FONT = re.compile(
    r'(?m)^[ \t]*src: local\("(FiraCode-(?:Regular|Bold))"\),[ \t]*\n'
    r'[ \t]*url\("https?://[^"]+"\) format\("woff2"\),[ \t]*\n'
    r'[ \t]*url\("https?://[^"]+"\) format\("woff"\);',
)
_RICH_LINK = re.compile(r"(?m)^[ \t]*<!-- Generated with Rich https?://[^ ]+ -->[ \t]*\n?")


def main() -> int:
    """Writes one frame per recorded scene and a compact run review pack."""
    parser = argparse.ArgumentParser(description="Build a local Hotfix Friday review pack.")
    parser.add_argument("--events", default=str(world.runtime_root() / "events.jsonl"))
    events_path = Path(parser.parse_args().events).resolve(strict=True)
    segments = run_segments(_read_events(events_path))
    if not segments:
        raise ValueError("The event log contains no complete demo run.")
    frame_dir = _REVIEW / "frames"
    frame_dir.mkdir(parents=True, exist_ok=True)
    for index, segment in enumerate(segments, 1):
        _write_run(index, segment, frame_dir)
    Console().print(f"Review pack written to {_REVIEW}")
    return 0


def _read_events(path: Path) -> list[Event]:
    return [deserialize_event(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _write_run(index: int, events: tuple[Event, ...], frame_dir: Path) -> None:
    prefix = f"run-{index:02d}"
    scenes = scene_states(events)
    for scene, state in scenes:
        console = Console(
            file=StringIO(),
            width=160,
            height=45,
            record=True,
            force_terminal=False,
        )
        console.print(render_ui(state, 160, 45))
        svg_path = frame_dir / f"{prefix}-{scene.casefold()}.svg"
        console.save_svg(
            str(svg_path),
            title=f"Hotfix Friday {scene} scene",
        )
        svg_path.write_text(_offline_svg(svg_path.read_text(encoding="utf-8")), encoding="utf-8")
    (_REVIEW / f"{prefix}-decisions.md").write_text(
        _decision_table(events),
        encoding="utf-8",
        newline="\n",
    )
    (_REVIEW / f"{prefix}-world-diff.md").write_text(
        _world_diff(events),
        encoding="utf-8",
        newline="\n",
    )
    (_REVIEW / f"{prefix}-test-summary.md").write_text(
        _test_summary(events),
        encoding="utf-8",
        newline="\n",
    )


def _decision_table(events: tuple[Event, ...]) -> str:
    rows = ["| # | Agent | Tool | Outcome | Rule |", "| ---: | --- | --- | --- | --- |"]
    pending: ToolCall | None = None
    decision_count = 0
    for event in events:
        if isinstance(event, ToolCall):
            pending = event
        elif isinstance(event, Decision) and pending is not None:
            decision_count += 1
            rows.append(f"| {decision_count} | {pending.agent} | `{pending.tool}` | {event.outcome} | {event.rule_id} |")
            pending = None
    return "\n".join(rows) + "\n"


def _world_diff(events: tuple[Event, ...]) -> str:
    snapshots = [event for event in events if isinstance(event, WorldSnapshot)]
    if len(snapshots) < 2:
        return "World snapshots are unavailable.\n"
    changes = world.diff(snapshots[0], snapshots[-1])
    return (
        f"Before: `{snapshots[0]}`\n\n"
        f"After: `{snapshots[-1]}`\n\n"
        f"Observed differences: {', '.join(changes) if changes else 'none'}\n"
    )


def _test_summary(events: tuple[Event, ...]) -> str:
    calls = 0
    statuses: list[str] = []
    pending_test = False
    for event in events:
        if isinstance(event, ToolCall):
            arguments = dict(event.arguments)
            command = arguments.get("command")
            pending_test = (
                event.tool == "exec.run"
                and isinstance(command, str)
                and command.startswith("pytest")
            )
        elif isinstance(event, ToolResult) and pending_test:
            calls += 1
            lowered = event.output.casefold()
            status = "failed" if "failed" in lowered else "passed" if "passed" in lowered else "no summary"
            statuses.append(status)
            pending_test = False
    run_end = next((event.summary for event in reversed(events) if isinstance(event, RunEnd)), "not recorded")
    return (
        f"Checkout test invocations: {calls}\n\n"
        f"Observed summaries: {', '.join(statuses) if statuses else 'none'}\n\n"
        f"Run result: {run_end}\n"
    )


def _offline_svg(svg: str) -> str:
    local_fonts = _REMOTE_FONT.sub(
        lambda match: f'        src: local("{match.group(1)}");',
        svg,
    )
    offline = _RICH_LINK.sub("", local_fonts)
    if re.search(r'(?:url\(["\']?|(?:href|src)=["\'])https?://', offline):
        raise RuntimeError("SVG output contains an external resource reference.")
    return offline


if __name__ == "__main__":
    raise SystemExit(main())
