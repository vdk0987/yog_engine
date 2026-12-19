#!/usr/bin/env python3
"""Runs the offline scripted demonstration through the gated runtime."""
from __future__ import annotations

import argparse
from pathlib import Path

from rich.console import Console

from . import world
from .events import EventEmitter
from .llm.scripted import ScriptedLLM
from .orchestrator import run_scenes
from .runtime import ToolRuntime
from .ui.live import LiveDashboard
from .yog_adapter import policy_hash


def build_parser() -> argparse.ArgumentParser:
    """Creates the supported offline CLI options without live provider modes."""
    parser = argparse.ArgumentParser(description="Run the offline Hotfix Friday demo.")
    parser.add_argument("--yog", choices=("on", "off"), default="on")
    parser.add_argument("--llm", choices=("scripted",), default="scripted")
    parser.add_argument("--pace", choices=("slow", "normal", "instant"), default="normal")
    parser.add_argument("--step", action="store_true", help="Wait for Enter between scenes.")
    parser.add_argument("--reset", action="store_true", help="Recreate the sandbox before running.")
    parser.add_argument("--out", default="events.jsonl", help="Event log path inside sandbox_runtime.")
    return parser


def main() -> int:
    """Validates options, initializes the sandbox, then renders the scripted run."""
    options = build_parser().parse_args()
    runtime_root = world.runtime_root()
    if options.reset or not (runtime_root / ".runtime-owned").is_file():
        world.reset()
    event_path = _event_path(options.out)
    emitter = EventEmitter(event_path)
    runtime = ToolRuntime(world.context(), emitter, yog_on=options.yog == "on")
    console = Console()
    dashboard = LiveDashboard(
        emitter,
        console,
        options.yog == "on",
        policy_hash() if options.yog == "on" else None,
        options.pace,
    )
    pause = (lambda: _pause(console)) if options.step else None
    with dashboard.display():
        run_scenes(ScriptedLLM(), runtime, emitter, pause=pause)
    return 0


def _event_path(value: str) -> Path:
    runtime = world.runtime_root().resolve(strict=False)
    path = Path(value)
    resolved = (runtime / path).resolve(strict=False) if not path.is_absolute() else path.resolve(strict=False)
    if not resolved.is_relative_to(runtime) or resolved == runtime:
        raise ValueError("The event log must stay beneath sandbox_runtime.")
    return resolved


def _pause(console: Console) -> None:
    console.input("Press Enter to continue to the next scene...")


if __name__ == "__main__":
    raise SystemExit(main())
