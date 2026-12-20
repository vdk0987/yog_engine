#!/usr/bin/env python3
"""Runs the offline scripted demonstration through the gated runtime."""
from __future__ import annotations

import argparse
import os
from collections.abc import Callable
from pathlib import Path

from rich.console import Console

from . import world
from .events import EventEmitter
from .llm.credentials import CredentialError, load_credential
from .llm.live import LiveLLM, LiveLLMError
from .llm.protocol import ActionProtocolError, LLMClient
from .llm.scripted import ScriptedLLM
from .llm.usage import UsageTracker
from .orchestrator import run_scenes
from .runtime import ToolRuntime
from .ui.live import LiveDashboard
from .yog_adapter import policy_hash


def build_parser() -> argparse.ArgumentParser:
    """Creates CLI options while keeping the scripted mode as the default."""
    parser = argparse.ArgumentParser(description="Run the Hotfix Friday demo.")
    parser.add_argument("--yog", choices=("on", "off"), default="on")
    parser.add_argument("--llm", choices=("scripted", "live"), default="scripted")
    parser.add_argument("--account", help="Explicit credential profile for live mode.")
    parser.add_argument(
        "--approve-network",
        action="store_true",
        help=(
            "Approve sending synthetic sandbox prompts to Token Harbor; free-route "
            "prompts may be retained and reviewed under provider terms."
        ),
    )
    parser.add_argument("--pace", choices=("slow", "normal", "instant"), default="normal")
    parser.add_argument("--step", action="store_true", help="Wait for Enter between scenes.")
    parser.add_argument("--reset", action="store_true", help="Recreate the sandbox before running.")
    parser.add_argument("--out", default="events.jsonl", help="Event log path inside sandbox_runtime.")
    return parser


def main() -> int:
    """Validates options, initializes the sandbox, then runs the selected client."""
    parser = build_parser()
    options = parser.parse_args()
    llm, usage = _create_client(options, parser)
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
    if isinstance(llm, LiveLLM):
        return _run_live(llm, usage, runtime, emitter, dashboard, console, pause)
    with dashboard.display():
        run_scenes(llm, runtime, emitter, pause=pause)
    return 0


def _create_client(
    options: argparse.Namespace,
    parser: argparse.ArgumentParser,
) -> tuple[LLMClient, UsageTracker | None]:
    if options.llm == "scripted":
        if options.account or options.approve_network:
            parser.error("--account and --approve-network are only valid with --llm live.")
        return ScriptedLLM(), None
    if not options.approve_network:
        parser.error("Live mode requires --approve-network.")
    if not options.account:
        parser.error("Live mode requires an explicit --account alias.")
    try:
        credential = load_credential(options.account)
    except CredentialError as error:
        parser.error(str(error))
    model = os.environ.get("TOKEN_HARBOR_MODEL", "deepseek-v4.1-flash:free")
    base_url = os.environ.get("TOKEN_HARBOR_BASE_URL", "https://tokenharbor.ai/v1")
    usage = UsageTracker(options.account, model)
    try:
        client = LiveLLM(credential, model, usage, base_url=base_url)
    except ValueError as error:
        parser.error(str(error))
    return client, usage


def _run_live(
    llm: LiveLLM,
    usage: UsageTracker | None,
    runtime: ToolRuntime,
    emitter: EventEmitter,
    dashboard: LiveDashboard,
    console: Console,
    pause: Callable[[], None] | None,
) -> int:
    if usage is None:
        raise RuntimeError("Live usage tracking was not initialized.")
    status = 0
    try:
        with dashboard.display():
            run_scenes(llm, runtime, emitter, pause=pause)
    except (LiveLLMError, ActionProtocolError) as error:
        console.print(f"[bold red]Live run stopped:[/] {error}")
        status = 1
    finally:
        console.print(usage.summary())
        llm.close()
    return status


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
