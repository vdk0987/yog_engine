#!/usr/bin/env python3
"""Checks Rich rendering against snapshots generated from the actual YOG-on run."""
from __future__ import annotations

from pathlib import Path

from rich.console import Console

from demo.hotfix_friday import world
from demo.hotfix_friday.events import Event, EventEmitter, deserialize_event
from demo.hotfix_friday.llm.scripted import ScriptedLLM
from demo.hotfix_friday.orchestrator import run_scenes
from demo.hotfix_friday.runtime import ToolRuntime
from demo.hotfix_friday.scripts.event_views import scene_states
from demo.hotfix_friday.scripts.review_pack import _offline_svg
from demo.hotfix_friday.ui.layout import render_ui

_GOLDEN = Path(__file__).parent / "golden"


def test_result_frames_match_the_approved_160_and_200_column_snapshots() -> None:
    """Renders completed real-policy event state at both recording dimensions."""
    world.reset()
    event_path = world.runtime_root() / "ui-render.jsonl"
    emitter = EventEmitter(event_path)
    run_scenes(ScriptedLLM(), ToolRuntime(world.context(), emitter), emitter)
    events: list[Event] = [
        deserialize_event(line)
        for line in event_path.read_text(encoding="utf-8").splitlines()
    ]
    result_state = dict(scene_states(events))["RESULT"]
    for width, height in ((160, 45), (200, 50)):
        console = Console(width=width, height=height, record=True, force_terminal=False)
        console.print(render_ui(result_state, width, height))
        actual = console.export_text(clear=True)
        expected = (_GOLDEN / f"frame_result_{width}x{height}.txt").read_text(encoding="utf-8")
        assert actual == expected
        assert max(map(len, actual.splitlines())) <= width


def test_review_svg_uses_no_external_resources() -> None:
    """Removes Rich's remote font fallback before review SVGs are saved."""
    generated = (
        '<!-- Generated with Rich https://www.textualize.io -->\n'
        '@font-face {\n'
        '  src: local("FiraCode-Regular"),\n'
        '    url("https://cdn.invalid/font.woff2") format("woff2"),\n'
        '    url("https://cdn.invalid/font.woff") format("woff");\n'
        '}\n'
    )
    result = _offline_svg(generated)
    assert "https://" not in result
    assert 'src: local("FiraCode-Regular");' in result
