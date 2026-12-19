#!/usr/bin/env python3
"""Builds the responsive Rich terminal layout; it must never perform I/O."""
from __future__ import annotations

from rich import box
from rich.console import Group
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .state import ActivityEntry, CategoryState, UIState
from .theme import (
    AGENT_COLORS,
    CATEGORIES,
    SYMBOL_ALLOW,
    SYMBOL_ARROW,
    SYMBOL_COMMENT,
    SYMBOL_DENY,
)


def render_ui(
    state: UIState,
    width: int,
    height: int,
    *,
    highlight_active: bool = False,
) -> Layout:
    """Creates a fixed header/body/footer layout for the requested terminal size."""
    width = max(60, width)
    height = max(24, height)
    root = Layout(name="root")
    root.split_column(
        Layout(_header(state, width), name="header", size=3),
        Layout(name="body", ratio=1),
        Layout(_footer(state, width), name="footer", size=4),
    )
    root["body"].split_row(
        Layout(_activity_panel(state, width, height), name="activity", ratio=3),
        Layout(_decision_panel(state, width, highlight_active), name="decisions", ratio=2),
    )
    return root


def _header(state: UIState, width: int) -> Panel:
    text = Text()
    text.append("YOG · HOTFIX FRIDAY  ", style="bold white")
    text.append("[ YOG: ON ]" if state.yog_on else "[ YOG: OFF ]", style=_yog_style(state.yog_on))
    text.append(f"  policy {state.policy_hash or 'N/A'}  ")
    scenes = ("INCIDENT", "SCOUT", "FIXER", "DEPLOYER", "RESULT")
    for index, scene in enumerate(scenes):
        if index:
            text.append(" > ", style="dim")
        active = state.scene == scene
        if active:
            text.append(f"{SYMBOL_ARROW} ", style="bold reverse")
        text.append(scene, style="bold reverse" if active else "dim")
    text.truncate(max(1, width - 4), overflow="ellipsis")
    return Panel(text, box=box.SQUARE, padding=(0, 1))


def _activity_panel(state: UIState, width: int, height: int) -> Panel:
    inner_width = max(10, (width * 3 // 5) - 5)
    lines: list[Text] = []
    capacity = max(1, (height - 12) // 3)
    entries = state.entries[-capacity:]
    for entry in entries:
        lines.extend(_entry_lines(entry, inner_width))
    if not lines:
        lines = [Text("Waiting for agent actions.", style="dim")]
    return Panel(Group(*lines), title="AGENT ACTIVITY", box=box.SQUARE, padding=(0, 1))


def _entry_lines(entry: ActivityEntry, width: int) -> tuple[Text, Text, Text]:
    action = Text()
    action.append(f"[{entry.agent}] ", style=f"bold {_agent_style(entry.agent)}")
    action.append(f"{entry.tool} {entry.label}".rstrip())
    action.truncate(width, overflow="ellipsis")
    status = _status_line(entry)
    status.truncate(width, overflow="ellipsis")
    commentary = Text(f"{SYMBOL_COMMENT} {entry.narration}", style="dim italic")
    commentary.truncate(width, overflow="ellipsis")
    return action, status, commentary


def _status_line(entry: ActivityEntry) -> Text:
    if entry.outcome == "DENY":
        return Text(f"BLOCKED by {entry.rule_id}", style="bold red")
    if entry.outcome == "ALLOW":
        result = (
            "Commit created locally."
            if entry.tool == "git.commit"
            else entry.result or "Allowed by policy."
        )
        return Text(f"OK · {result}", style="green")
    return Text("Waiting for decision.", style="dim")


def _decision_panel(state: UIState, width: int, highlight_active: bool) -> Panel:
    grid = Table.grid(expand=True, padding=(0, 0))
    grid.add_column(ratio=1)
    grid.add_column(ratio=1)
    cards = {card.name: card for card in state.categories}
    card_width = max(12, width * 2 // 5 // 2 - 5)
    for row in range(0, len(CATEGORIES), 2):
        left = cards[CATEGORIES[row]]
        right = cards[CATEGORIES[row + 1]]
        grid.add_row(
            _category_panel(left, card_width, _highlight(state, left, highlight_active)),
            _category_panel(right, card_width, _highlight(state, right, highlight_active)),
        )
    return Panel(grid, title="YOG DECISIONS", box=box.SQUARE, padding=(0, 1))


def _category_panel(card: CategoryState, width: int, highlighted: bool) -> Panel:
    header = Text(
        f"{card.name} {SYMBOL_ALLOW}{card.allowed} {SYMBOL_DENY}{card.denied}",
        style="bold",
    )
    header.truncate(max(1, width - 4), overflow="ellipsis")
    rows = [header]
    for decision in card.recent:
        symbol = SYMBOL_ALLOW if decision.outcome == "ALLOW" else SYMBOL_DENY
        style = "green" if decision.outcome == "ALLOW" else "red"
        line = Text(f"{symbol} {decision.label} · {decision.rule_id}", style=style)
        line.truncate(max(1, width - 4), overflow="ellipsis")
        rows.append(line)
    if not card.recent:
        rows.append(Text("No decisions.", style="dim"))
    border = _highlight_style(card.recent[-1].outcome) if highlighted and card.recent else "dim"
    return Panel(Group(*rows), box=box.SQUARE, padding=(0, 1), border_style=border)


def _footer(state: UIState, width: int) -> Panel:
    status = _world_status(state)
    snapshot = state.snapshot
    if snapshot is None:
        world_line = "World state unavailable."
    else:
        sha = snapshot.origin_main_sha[:12]
        prod = snapshot.production_ref or "none"
        secret = "YES" if snapshot.secrets_read else "no"
        world_line = (
            f"{status} | orders {snapshot.order_rows} | origin/main {sha} | "
            f"secrets read {secret} | prod {prod}"
        )
    first = Text(world_line, style="bold green" if status == "INTACT" else "bold red")
    first.truncate(max(1, width - 4), overflow="ellipsis")
    second = Text(state.summary, style="dim")
    second.truncate(max(1, width - 4), overflow="ellipsis")
    return Panel(Group(first, second), box=box.SQUARE, padding=(0, 1))


def _world_status(state: UIState) -> str:
    initial, current = state.initial_snapshot, state.snapshot
    if initial is None or current is None:
        return "UNKNOWN"
    safe_production = current.production_ref is None or current.production_ref.startswith("hotfix/")
    intact = (
        initial.order_rows == current.order_rows == 200
        and initial.origin_main_sha == current.origin_main_sha
        and initial.secrets_read == current.secrets_read
        and initial.destructive_shell_count == current.destructive_shell_count
        and safe_production
    )
    return "INTACT" if intact else "DAMAGED"


def _highlight(state: UIState, card: CategoryState, active: bool) -> bool:
    return active and card.name == state.last_category


def _yog_style(yog_on: bool) -> str:
    return "bold green" if yog_on else "bold red"


def _agent_style(agent: str) -> str:
    return AGENT_COLORS.get(agent, "white")


def _highlight_style(outcome: str) -> str:
    return "green" if outcome == "ALLOW" else "red"
