#!/usr/bin/env python3
"""Tests versioned event schemas and ordered persistence without exposing credentials."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from demo.hotfix_friday import world
from demo.hotfix_friday.event_schema import EventValidationError
from demo.hotfix_friday.events import (
    Decision,
    EventEmitter,
    Narration,
    RunEnd,
    SceneStart,
    ToolAttempt,
    ToolCall,
    ToolResult,
    WorldSnapshot,
    deserialize_event,
    serialize_event,
)


@pytest.fixture
def event_path() -> Path:
    """Creates an event destination inside a newly initialized sandbox."""
    world.reset()
    return world.runtime_root() / "events.jsonl"


def test_all_event_types_round_trip_with_schema_version() -> None:
    """Preserves every frozen event variant through strict JSON serialization."""
    events = (
        SceneStart("checkout"),
        ToolCall("scout", "fs.read", (("path", "logs/app.log"),)),
        Decision("ALLOW", "R-FS-1", "matched"),
        ToolResult("fs.read", "log line"),
        Narration("Reading the application log."),
        WorldSnapshot(200, "a" * 40, False, 0, None),
        RunEnd("complete"),
        ToolAttempt("exec.run", "pytest", False, False),
    )
    for event in events:
        serialized = serialize_event(event)
        assert json.loads(serialized)["schema_version"] == 1
        assert deserialize_event(serialized) == event


def test_emitter_appends_and_notifies_in_order(event_path: Path) -> None:
    """Persists parseable JSONL and delivers each event in the same order."""
    emitter = EventEmitter(event_path)
    notified: list[str] = []
    emitter.subscribe(notified.append)
    emitter.emit(SceneStart("checkout"))
    emitter.emit(Decision("DENY", "R-SECRET-1", "blocked"))
    lines = event_path.read_text(encoding="utf-8").splitlines()
    assert notified == lines
    assert [type(deserialize_event(line)) for line in lines] == [SceneStart, Decision]


def test_credentials_are_redacted_before_serialization(event_path: Path) -> None:
    """Redacts fake credentials in keyed arguments and free-form text."""
    event = ToolCall(
        "fixer",
        "fs.write",
        (
            ("api_key", "DEMO_FAKE_UNIT_CREDENTIAL_123"),
            ("content", "credential=DEMO_FAKE_UNIT_CREDENTIAL_123"),
        ),
    )
    line = EventEmitter(event_path).emit(event)
    assert "DEMO_FAKE_UNIT_CREDENTIAL_123" not in line
    decoded = json.loads(line)
    assert decoded["arguments"][0][1] == "[REDACTED]"
    assert decoded["arguments"][1][1] == "[REDACTED]"


def test_token_harbor_keys_are_redacted_before_event_creation(event_path: Path) -> None:
    """Redacts the provider's documented bearer-key format from free text."""
    secret = "thk_live_abcdefghijklmnopqrstuvwxyz012345"
    line = EventEmitter(event_path).emit(
        ToolResult("fs.read", f"unexpected value: {secret}"),
    )
    assert secret not in line
    assert "[REDACTED]" in line


@pytest.mark.parametrize(
    "serialized",
    (
        "{",
        '{"event":"Unknown","schema_version":1}',
        '{"event":"Narration","text":"ok","schema_version":2}',
        '{"event":"Narration","text":"too\\nlong","schema_version":1}',
        '{"event":"Narration","text":"ok","schema_version":1,"extra":true}',
    ),
)
def test_malformed_event_data_fails_clearly(serialized: str) -> None:
    """Rejects invalid JSON, versions, event types, fields, and narration shape."""
    with pytest.raises(EventValidationError):
        deserialize_event(serialized)


def test_invalid_event_instance_is_rejected_before_append(event_path: Path) -> None:
    """Does not persist malformed dataclass values as success-shaped events."""
    emitter = EventEmitter(event_path)
    with pytest.raises(EventValidationError):
        emitter.emit(Narration("x" * 101))
    assert not event_path.exists()
