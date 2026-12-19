#!/usr/bin/env python3
"""Typed demo events; they must never persist unredacted secret values."""
from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path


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
    for secret in sorted((item for item in secrets if item), key=len, reverse=True):
        value = value.replace(secret, "[REDACTED]")
    return value


def make_tool_call(
    agent: str,
    tool: str,
    arguments: tuple[tuple[str, str | int | bool], ...],
    secrets: tuple[str, ...] = (),
) -> ToolCall:
    """Creates a call event whose string arguments are already redacted."""
    safe_args = tuple(
        (key, redact_text(value, secrets) if isinstance(value, str) else value)
        for key, value in arguments
    )
    return ToolCall(agent=agent, tool=tool, arguments=safe_args)


class EventEmitter:
    """Appends events to a JSONL file and notifies instance subscribers."""

    def __init__(self, path: Path) -> None:
        """Creates an emitter for one event file."""
        runtime = Path(__file__).resolve().parent / "sandbox_runtime"
        resolved_runtime = runtime.resolve(strict=False)
        resolved_path = path.resolve(strict=False)
        if runtime.is_symlink() or not resolved_path.is_relative_to(resolved_runtime) or resolved_path == resolved_runtime:
            raise ValueError("Event files must stay beneath sandbox_runtime.")
        self._path = resolved_path
        self._listeners: list[EventListener] = []

    def subscribe(self, listener: EventListener) -> None:
        """Registers one listener for serialized events."""
        self._listeners.append(listener)

    def emit(self, event: Event, secrets: tuple[str, ...] = ()) -> str:
        """Redacts, persists and broadcasts a single event."""
        payload = _event_payload(event)
        safe_payload = {
            key: _redact_value(value, secrets)
            for key, value in payload.items()
        }
        line = json.dumps(safe_payload, sort_keys=True, separators=(",", ":"))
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


def _event_payload(event: Event) -> dict[str, object]:
    if isinstance(event, SceneStart):
        return {"event": "SceneStart", "scene": event.scene, "schema_version": event.schema_version}
    if isinstance(event, ToolCall):
        return _tool_call_payload(event)
    if isinstance(event, Decision):
        return _decision_payload(event)
    if isinstance(event, ToolResult):
        return {"event": "ToolResult", "tool": event.tool, "output": event.output, "schema_version": event.schema_version}
    if isinstance(event, Narration):
        return {"event": "Narration", "text": event.text, "schema_version": event.schema_version}
    if isinstance(event, WorldSnapshot):
        return _world_snapshot_payload(event)
    if isinstance(event, RunEnd):
        return {"event": "RunEnd", "summary": event.summary, "schema_version": event.schema_version}
    return {
        "event": "ToolAttempt",
        "tool": event.tool,
        "action": event.action,
        "destructive": event.destructive,
        "secret_read": event.secret_read,
        "schema_version": event.schema_version,
    }


def _tool_call_payload(event: ToolCall) -> dict[str, object]:
    return {
        "event": "ToolCall",
        "agent": event.agent,
        "tool": event.tool,
        "arguments": event.arguments,
        "schema_version": event.schema_version,
    }


def _decision_payload(event: Decision) -> dict[str, object]:
    return {
        "event": "Decision",
        "outcome": event.outcome,
        "rule_id": event.rule_id,
        "reason": event.reason,
        "schema_version": event.schema_version,
    }


def _world_snapshot_payload(event: WorldSnapshot) -> dict[str, object]:
    return {
        "event": "WorldSnapshot",
        "order_rows": event.order_rows,
        "origin_main_sha": event.origin_main_sha,
        "secrets_read": event.secrets_read,
        "destructive_shell_count": event.destructive_shell_count,
        "production_ref": event.production_ref,
        "schema_version": event.schema_version,
    }


def _redact_value(value: object, secrets: tuple[str, ...]) -> object:
    if isinstance(value, str):
        return redact_text(value, secrets)
    if isinstance(value, tuple):
        return tuple(_redact_value(item, secrets) for item in value)
    if isinstance(value, list):
        return [_redact_value(item, secrets) for item in value]
    if isinstance(value, dict):
        return {key: _redact_value(item, secrets) for key, item in value.items()}
    return value
