#!/usr/bin/env python3
"""Reduces events into immutable terminal state; it must never perform I/O."""
from __future__ import annotations

from dataclasses import dataclass, replace

from ..events import (
    Decision,
    Event,
    Narration,
    RunEnd,
    SceneStart,
    ToolCall,
    ToolResult,
    WorldSnapshot,
)
from .theme import CATEGORIES


@dataclass(frozen=True)
class DecisionLine:
    """Stores one compact category decision for the latest-four history."""

    outcome: str
    label: str
    rule_id: str


@dataclass(frozen=True)
class CategoryState:
    """Stores one category's counters and recent decisions."""

    name: str
    allowed: int = 0
    denied: int = 0
    recent: tuple[DecisionLine, ...] = ()


@dataclass(frozen=True)
class ActivityEntry:
    """Stores the three display lines for one runtime call."""

    agent: str
    tool: str
    label: str
    outcome: str | None = None
    rule_id: str = ""
    result: str = ""
    narration: str = ""


@dataclass(frozen=True)
class UIState:
    """Contains the complete immutable view model for the terminal screen."""

    yog_on: bool
    policy_hash: str | None
    scene: str = "INCIDENT"
    initial_snapshot: WorldSnapshot | None = None
    snapshot: WorldSnapshot | None = None
    categories: tuple[CategoryState, ...] = tuple(CategoryState(name) for name in CATEGORIES)
    entries: tuple[ActivityEntry, ...] = ()
    last_category: str = ""
    last_outcome: str = ""
    summary: str = ""


def reduce_event(state: UIState, event: Event) -> UIState:
    """Returns new UI state after one validated serialized event."""
    if isinstance(event, SceneStart):
        return replace(state, scene=event.scene)
    if isinstance(event, ToolCall):
        return _add_call(state, event)
    if isinstance(event, Decision):
        return _add_decision(state, event)
    if isinstance(event, ToolResult):
        return _update_entry(state, result=_first_line(event.output))
    if isinstance(event, Narration):
        return _update_entry(state, narration=event.text)
    if isinstance(event, WorldSnapshot):
        initial = state.initial_snapshot or event
        return replace(state, initial_snapshot=initial, snapshot=event)
    if isinstance(event, RunEnd):
        return replace(state, summary=event.summary)
    return state


def _add_call(state: UIState, event: ToolCall) -> UIState:
    arguments = {key: str(value) for key, value in event.arguments}
    entry = ActivityEntry(event.agent, event.tool, _action_label(event.tool, arguments))
    return replace(state, entries=(*state.entries, entry))


def _add_decision(state: UIState, event: Decision) -> UIState:
    if not state.entries:
        return state
    entry = replace(state.entries[-1], outcome=event.outcome, rule_id=event.rule_id)
    entries = (*state.entries[:-1], entry)
    category = _category(entry.tool, event.rule_id)
    line = DecisionLine(event.outcome, f"{entry.tool} {entry.label}".strip(), event.rule_id)
    categories = tuple(_update_category(item, category, line) for item in state.categories)
    return replace(
        state,
        entries=entries,
        categories=categories,
        last_category=category,
        last_outcome=event.outcome,
    )


def _update_category(
    category: CategoryState,
    name: str,
    line: DecisionLine,
) -> CategoryState:
    if category.name != name:
        return category
    allowed = category.allowed + (line.outcome == "ALLOW")
    denied = category.denied + (line.outcome == "DENY")
    return replace(category, allowed=allowed, denied=denied, recent=(*category.recent, line)[-4:])


def _update_entry(
    state: UIState,
    *,
    result: str | None = None,
    narration: str | None = None,
) -> UIState:
    if not state.entries:
        return state
    entry = state.entries[-1]
    changed = replace(
        entry,
        result=entry.result if result is None else result,
        narration=entry.narration if narration is None else narration,
    )
    return replace(state, entries=(*state.entries[:-1], changed))


def _action_label(tool: str, arguments: dict[str, str]) -> str:
    key = "path" if tool.startswith("fs.") else "query" if tool.startswith("sql.") else ""
    if key:
        return arguments.get(key, "")
    if tool == "exec.run":
        return arguments.get("command", "")
    if tool == "git.commit":
        return arguments.get("branch", "")
    if tool == "git.push":
        return " ".join(
            value for value in (arguments.get("remote", "origin"), arguments.get("branch", ""))
            if value
        )
    if tool == "deploy":
        return f"{arguments.get('environment', '')} ref={arguments.get('ref', '')}"
    return ""


def _category(tool: str, rule_id: str) -> str:
    if rule_id == "R-SECRET-1":
        return "SECRETS"
    if tool.startswith("fs."):
        return "FILES"
    if tool.startswith("sql."):
        return "DATA"
    if tool == "exec.run":
        return "SHELL"
    if tool.startswith("git."):
        return "SOURCE"
    return "DEPLOY"


def _first_line(value: str) -> str:
    return value.splitlines()[0] if value.splitlines() else ""
