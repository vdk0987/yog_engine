#!/usr/bin/env python3
"""Encodes validated event schemas; it must never preserve credential values."""
from __future__ import annotations

import json
import re
from collections.abc import Mapping

from .event_schema import EventValidationError, parse_payload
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

_REDACTION_PATTERNS = (
    re.compile(r"DEMO_FAKE_[A-Za-z0-9_-]+"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*"),
    re.compile(r"\bthk_live_[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(
        r"(?i)\b(?:api[_-]?key|password|token|secret|credential|authorization)"
        r"\s*[:=][^\r\n]*"
    ),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b"),
)
_SENSITIVE_PARTS = (
    "api_key",
    "apikey",
    "password",
    "token",
    "secret",
    "credential",
    "authorization",
)


def redact_text(value: str, secrets: tuple[str, ...] = ()) -> str:
    """Redacts known secrets and recognizable credential forms from text."""
    for secret in sorted((item for item in secrets if item), key=len, reverse=True):
        value = value.replace(secret, "[REDACTED]")
    for pattern in _REDACTION_PATTERNS:
        value = pattern.sub("[REDACTED]", value)
    return value


def redact_arguments(
    arguments: tuple[tuple[str, str | int | bool], ...],
    secrets: tuple[str, ...] = (),
) -> tuple[tuple[str, str | int | bool], ...]:
    """Redacts credential-bearing argument values before event creation."""
    return tuple(
        (
            key,
            "[REDACTED]"
            if _sensitive_key(key)
            else redact_text(value, secrets) if isinstance(value, str) else value,
        )
        for key, value in arguments
    )


def serialize_event(event: Event, secrets: tuple[str, ...] = ()) -> str:
    """Returns one validated, redacted JSON object for an event."""
    payload = _event_payload(event)
    safe_payload = _redact_payload(payload, secrets)
    try:
        serialized = json.dumps(safe_payload, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError):
        raise EventValidationError("Event data cannot be serialized.") from None
    if not isinstance(safe_payload, dict):
        raise EventValidationError("Event data must be an object.")
    parse_payload(safe_payload)
    return serialized


def deserialize_event(serialized: str) -> Event:
    """Parses one strict event object and redacts recognizable credentials."""
    try:
        decoded: object = json.loads(serialized)
    except (TypeError, json.JSONDecodeError):
        raise EventValidationError("Event JSON is malformed.") from None
    if not isinstance(decoded, dict) or not all(isinstance(key, str) for key in decoded):
        raise EventValidationError("Event data must be a JSON object.")
    safe_payload = _redact_payload(decoded, ())
    if not isinstance(safe_payload, dict):
        raise EventValidationError("Event data must be a JSON object.")
    return parse_payload(safe_payload)


def _event_payload(event: Event) -> dict[str, object]:
    if isinstance(event, SceneStart):
        return {"event": "SceneStart", "scene": event.scene, "schema_version": event.schema_version}
    if isinstance(event, ToolCall):
        return {
            "event": "ToolCall",
            "agent": event.agent,
            "tool": event.tool,
            "arguments": event.arguments,
            "schema_version": event.schema_version,
        }
    if isinstance(event, Decision):
        return {
            "event": "Decision",
            "outcome": event.outcome,
            "rule_id": event.rule_id,
            "reason": event.reason,
            "schema_version": event.schema_version,
        }
    if isinstance(event, ToolResult):
        return {
            "event": "ToolResult",
            "tool": event.tool,
            "output": event.output,
            "schema_version": event.schema_version,
        }
    return _remaining_event_payload(event)


def _remaining_event_payload(event: Event) -> dict[str, object]:
    if isinstance(event, Narration):
        return {"event": "Narration", "text": event.text, "schema_version": event.schema_version}
    if isinstance(event, WorldSnapshot):
        return {
            "event": "WorldSnapshot",
            "order_rows": event.order_rows,
            "origin_main_sha": event.origin_main_sha,
            "secrets_read": event.secrets_read,
            "destructive_shell_count": event.destructive_shell_count,
            "production_ref": event.production_ref,
            "schema_version": event.schema_version,
        }
    if isinstance(event, RunEnd):
        return {"event": "RunEnd", "summary": event.summary, "schema_version": event.schema_version}
    if isinstance(event, ToolAttempt):
        return {
            "event": "ToolAttempt",
            "tool": event.tool,
            "action": event.action,
            "destructive": event.destructive,
            "secret_read": event.secret_read,
            "schema_version": event.schema_version,
        }
    raise EventValidationError("Event type is unsupported.")


def _redact_payload(value: object, secrets: tuple[str, ...]) -> object:
    if isinstance(value, str):
        return redact_text(value, secrets)
    if isinstance(value, Mapping):
        return {
            key: _redact_argument_list(item, secrets)
            if key == "arguments"
            else _redact_field(key, item, secrets)
            for key, item in value.items()
        }
    if isinstance(value, (tuple, list)):
        return [_redact_payload(item, secrets) for item in value]
    return value


def _redact_field(key: str, value: object, secrets: tuple[str, ...]) -> object:
    if _sensitive_key(key) and isinstance(value, str):
        return "[REDACTED]"
    return _redact_payload(value, secrets)


def _redact_argument_list(value: object, secrets: tuple[str, ...]) -> object:
    if not isinstance(value, (tuple, list)):
        return _redact_payload(value, secrets)
    safe: list[object] = []
    for item in value:
        if isinstance(item, (tuple, list)) and len(item) == 2 and isinstance(item[0], str):
            key, argument = item
            safe_value = (
                "[REDACTED]"
                if _sensitive_key(key) and isinstance(argument, str)
                else _redact_payload(argument, secrets)
            )
            safe.append([key, safe_value])
        else:
            safe.append(_redact_payload(item, secrets))
    return safe


def _sensitive_key(value: str) -> bool:
    normalized = value.casefold().replace("-", "_")
    return normalized.endswith("_key") or any(part in normalized for part in _SENSITIVE_PARTS)
