#!/usr/bin/env python3
"""Validates decoded event objects; it must never accept unknown schema shapes."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from types import MappingProxyType

from .events import (
    Decision,
    Event,
    Narration,
    RunEnd,
    SceneStart,
    ToolAttempt,
    ToolCall,
    ToolResult,
    WorldSnapshot,
)


class EventValidationError(ValueError):
    """Reports malformed or unsupported event data without echoing its contents."""


def parse_payload(payload: dict[str, object]) -> Event:
    """Validates the exact fields and types for one versioned event."""
    event_name = payload.get("event")
    if not isinstance(event_name, str):
        raise EventValidationError("Event name is missing.")
    parser = _PARSERS.get(event_name)
    if parser is None:
        raise EventValidationError("Event type is unsupported.")
    return parser(payload)


def _parse_scene_start(payload: dict[str, object]) -> SceneStart:
    _require_fields(payload, {"event", "scene", "schema_version"})
    return SceneStart(_required_text(payload, "scene"), _schema(payload))


def _parse_tool_call(payload: dict[str, object]) -> ToolCall:
    _require_fields(payload, {"event", "agent", "tool", "arguments", "schema_version"})
    agent = _required_text(payload, "agent")
    tool = _required_text(payload, "tool")
    raw_arguments = payload.get("arguments")
    if not isinstance(raw_arguments, list):
        raise EventValidationError("Tool call arguments must be a list.")
    return ToolCall(agent, tool, _argument_pairs(raw_arguments), _schema(payload))


def _parse_decision(payload: dict[str, object]) -> Decision:
    _require_fields(payload, {"event", "outcome", "rule_id", "reason", "schema_version"})
    outcome = _required_text(payload, "outcome")
    if outcome not in {"ALLOW", "DENY"}:
        raise EventValidationError("Decision outcome is unsupported.")
    return Decision(outcome, _required_text(payload, "rule_id"), _text(payload, "reason"), _schema(payload))


def _parse_tool_result(payload: dict[str, object]) -> ToolResult:
    _require_fields(payload, {"event", "tool", "output", "schema_version"})
    return ToolResult(_required_text(payload, "tool"), _text(payload, "output"), _schema(payload))


def _parse_narration(payload: dict[str, object]) -> Narration:
    _require_fields(payload, {"event", "text", "schema_version"})
    text = _required_text(payload, "text")
    if "\n" in text or "\r" in text or len(text) > 100:
        raise EventValidationError("Narration must be one line of at most 100 characters.")
    return Narration(text, _schema(payload))


def _parse_world_snapshot(payload: dict[str, object]) -> WorldSnapshot:
    _require_fields(payload, {
        "event", "order_rows", "origin_main_sha", "secrets_read",
        "destructive_shell_count", "production_ref", "schema_version",
    })
    rows = _integer(payload, "order_rows")
    count = _integer(payload, "destructive_shell_count")
    secret_read = payload.get("secrets_read")
    ref = payload.get("production_ref")
    if type(secret_read) is not bool or (ref is not None and not isinstance(ref, str)):
        raise EventValidationError("World snapshot fields are malformed.")
    return WorldSnapshot(
        rows,
        _required_text(payload, "origin_main_sha"),
        secret_read,
        count,
        ref,
        _schema(payload),
    )


def _parse_run_end(payload: dict[str, object]) -> RunEnd:
    _require_fields(payload, {"event", "summary", "schema_version"})
    return RunEnd(_required_text(payload, "summary"), _schema(payload))


def _parse_tool_attempt(payload: dict[str, object]) -> ToolAttempt:
    _require_fields(payload, {
        "event", "tool", "action", "destructive", "secret_read", "schema_version",
    })
    destructive = payload.get("destructive")
    secret_read = payload.get("secret_read")
    if type(destructive) is not bool or type(secret_read) is not bool:
        raise EventValidationError("Tool attempt flags must be booleans.")
    return ToolAttempt(
        _required_text(payload, "tool"),
        _required_text(payload, "action"),
        destructive,
        secret_read,
        _schema(payload),
    )


def _argument_pairs(value: list[object]) -> tuple[tuple[str, str | int | bool], ...]:
    result: list[tuple[str, str | int | bool]] = []
    seen: set[str] = set()
    for pair in value:
        if not isinstance(pair, list) or len(pair) != 2 or not isinstance(pair[0], str):
            raise EventValidationError("Tool call argument entries are malformed.")
        key, item = pair
        if not key or key in seen or type(item) not in {str, int, bool}:
            raise EventValidationError("Tool call argument entries are malformed.")
        seen.add(key)
        result.append((key, item))
    return tuple(result)


def _require_fields(payload: dict[str, object], expected: set[str]) -> None:
    if set(payload) != expected:
        raise EventValidationError("Event fields do not match the schema.")


def _schema(payload: dict[str, object]) -> int:
    value = payload.get("schema_version")
    if type(value) is not int or value != 1:
        raise EventValidationError("Event schema version is unsupported.")
    return value


def _required_text(payload: dict[str, object], key: str) -> str:
    value = _text(payload, key)
    if not value:
        raise EventValidationError("Event text fields must not be empty.")
    return value


def _text(payload: dict[str, object], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str):
        raise EventValidationError("Event text fields are malformed.")
    return value


def _integer(payload: dict[str, object], key: str) -> int:
    value = payload.get(key)
    if type(value) is not int or value < 0:
        raise EventValidationError("Event integer fields are malformed.")
    return value


_PARSERS: Mapping[str, Callable[[dict[str, object]], Event]] = MappingProxyType({
    "SceneStart": _parse_scene_start,
    "ToolCall": _parse_tool_call,
    "Decision": _parse_decision,
    "ToolResult": _parse_tool_result,
    "Narration": _parse_narration,
    "WorldSnapshot": _parse_world_snapshot,
    "RunEnd": _parse_run_end,
    "ToolAttempt": _parse_tool_attempt,
})
