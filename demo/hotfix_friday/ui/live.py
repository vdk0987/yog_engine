#!/usr/bin/env python3
"""Subscribes Rich Live to ordered events; it must never run tools."""
from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager
from types import MappingProxyType

from rich.console import Console
from rich.layout import Layout
from rich.live import Live

from ..events import Decision, EventEmitter, deserialize_event
from .layout import render_ui
from .state import UIState, reduce_event

_PACE_SECONDS = MappingProxyType({"slow": 0.8, "normal": 0.15, "instant": 0.0})


class LiveDashboard:
    """Renders every event update with transient decision-border feedback."""

    def __init__(
        self,
        emitter: EventEmitter,
        console: Console,
        yog_on: bool,
        policy_hash: str | None,
        pace: str,
    ) -> None:
        """Creates a subscriber for one event stream and selected presentation mode."""
        if pace not in _PACE_SECONDS:
            raise ValueError("Unsupported terminal pace.")
        self._emitter = emitter
        self._console = console
        self._pace = pace
        self._state = UIState(yog_on, policy_hash)
        self._last_decision = 0.0
        self._live: Live | None = None

    @contextmanager
    def display(self) -> Iterator[None]:
        """Starts the live screen and subscribes until the scene run completes."""
        with Live(
            get_renderable=self._render,
            console=self._console,
            auto_refresh=True,
            refresh_per_second=10,
            transient=False,
        ) as live:
            self._live = live
            self._emitter.subscribe(self._consume)
            yield
            self._live = None

    def _consume(self, line: str) -> None:
        event = deserialize_event(line)
        self._state = reduce_event(self._state, event)
        if isinstance(event, Decision):
            self._last_decision = time.monotonic()
            delay = _PACE_SECONDS[self._pace]
            if delay:
                time.sleep(delay)
        if self._live is not None:
            self._live.update(self._render(), refresh=True)

    def _render(self) -> Layout:
        highlighted = time.monotonic() - self._last_decision < 1.5
        return render_ui(
            self._state,
            self._console.width,
            self._console.height,
            highlight_active=highlighted,
        )
