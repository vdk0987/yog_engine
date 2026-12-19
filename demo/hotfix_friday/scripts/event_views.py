#!/usr/bin/env python3
"""Builds immutable UI snapshots from completed event sequences."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

from ..events import Decision, Event, RunEnd, SceneStart
from ..ui.state import UIState, reduce_event


def scene_states(events: Sequence[Event], yog_on: bool = True) -> tuple[tuple[str, UIState], ...]:
    """Returns the final UI state for each named scene in one run."""
    state = UIState(yog_on, None)
    current = ""
    scenes: list[tuple[str, UIState]] = []
    for event in events:
        if isinstance(event, SceneStart):
            if current:
                scenes.append((current, state))
            current = event.scene
        if isinstance(event, Decision) and event.rule_id == "yog-off":
            state = replace(state, yog_on=False)
        state = reduce_event(state, event)
        if isinstance(event, RunEnd) and current:
            scenes.append((current, state))
            current = ""
    if current:
        scenes.append((current, state))
    return tuple(scenes)


def run_segments(events: Sequence[Event]) -> tuple[tuple[Event, ...], ...]:
    """Splits concatenated JSONL events at RunEnd boundaries."""
    segments: list[tuple[Event, ...]] = []
    current: list[Event] = []
    for event in events:
        current.append(event)
        if isinstance(event, RunEnd):
            segments.append(tuple(current))
            current = []
    if current:
        segments.append(tuple(current))
    return tuple(segments)
