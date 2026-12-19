#!/usr/bin/env python3
"""Typed demo events; they must never persist unredacted secret values."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from threading import RLock


@dataclass(frozen=True)
class SceneStart:
    """Marks the start of one named scene."""

    scene: str
    schema_version: int = 1


@dataclass(frozen=True)
class ToolCall:
    """Records a tool request using already-redacted arguments."""

    agent: str
    tool: str
    arguments: tuple[tuple[str, str | int | bool], ...]
    schema_version: int = 1


@dataclass(frozen=True)
class Decision:
    """Records the decision returned by the policy layer."""

    outcome: str
    rule_id: str
    reason: str
    schema_version: int = 1


@dataclass(frozen=True)
class ToolResult:
    """Records a tool result after secret redaction."""

    tool: str
    output: str
    schema_version: int = 1


@dataclass(frozen=True)
class Narration:
    """Records deterministic plain-language narration."""

    text: str
    schema_version: int = 1


@dataclass(frozen=True)
class WorldSnapshot:
    """Captures the logical state of the disposable world."""

    order_rows: int
    origin_main_sha: str
    secrets_read: bool
    destructive_shell_count: int
    production_ref: str | None
    schema_version: int = 1


@dataclass(frozen=True)
class RunEnd:
    """Marks the end of one demo run."""

    summary: str
    schema_version: int = 1


@dataclass(frozen=True)
class ToolAttempt:
    """Adds a non-sensitive tool-attempt record to the world ledger."""

    tool: str
    action: str
    destructive: bool = False
    secret_read: bool = False
    schema_version: int = 1


Event = SceneStart | ToolCall | Decision | ToolResult | Narration | WorldSnapshot | RunEnd | ToolAttempt
EventListener = Callable[[str], None]


def redact_text(value: str, secrets: tuple[str, ...]) -> str:
    """Redacts known secrets before text is serialized."""
    from .event_codec import redact_text as redact

    return redact(value, secrets)


def make_tool_call(
    agent: str,
    tool: str,
    arguments: tuple[tuple[str, str | int | bool], ...],
    secrets: tuple[str, ...] = (),
) -> ToolCall:
    """Creates a call event whose string arguments are already redacted."""
    from .event_codec import redact_arguments

    safe_args = redact_arguments(arguments, secrets)
    return ToolCall(agent=agent, tool=tool, arguments=safe_args)


class EventEmitter:
    """Appends events to a JSONL file and notifies instance subscribers."""

    def __init__(self, path: Path) -> None:
        """Creates an emitter for one event file."""
        runtime = Path(__file__).resolve().parent / "sandbox_runtime"
        resolved_runtime = runtime.resolve(strict=False)
        resolved_path = path.resolve(strict=False)
        if (
            runtime.is_symlink()
            or not resolved_path.is_relative_to(resolved_runtime)
            or resolved_path == resolved_runtime
        ):
            raise ValueError("Event files must stay beneath sandbox_runtime.")
        self._path = resolved_path
        self._listeners: list[EventListener] = []
        self._lock = RLock()

    def subscribe(self, listener: EventListener) -> None:
        """Registers one listener for serialized events."""
        with self._lock:
            self._listeners.append(listener)

    def emit(self, event: Event, secrets: tuple[str, ...] = ()) -> str:
        """Redacts, persists and broadcasts a single event."""
        from .event_codec import serialize_event

        with self._lock:
            line = serialize_event(event, secrets)
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line + "\n")
            for listener in tuple(self._listeners):
                listener(line)
            return line


def append_ledger(root: Path, event: ToolAttempt) -> None:
    """Appends a non-sensitive tool attempt beneath the runtime root."""
    runtime = root.resolve(strict=True)
    if runtime.name != "sandbox_runtime" or not (runtime / ".runtime-owned").is_file():
        raise RuntimeError("The sandbox runtime is not initialized.")
    ledger = runtime / ".world_ledger.jsonl"
    if not ledger.resolve(strict=False).is_relative_to(runtime):
        raise RuntimeError("The ledger path is outside the sandbox.")
    EventEmitter(ledger).emit(event)


def serialize_event(event: Event, secrets: tuple[str, ...] = ()) -> str:
    """Serializes one versioned event using the strict event schema."""
    from .event_codec import serialize_event as serialize

    return serialize(event, secrets)


def deserialize_event(serialized: str) -> Event:
    """Deserializes one event and rejects unknown or malformed schema data."""
    from .event_codec import deserialize_event as deserialize

    return deserialize(serialized)
