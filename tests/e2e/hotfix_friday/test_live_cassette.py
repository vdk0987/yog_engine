#!/usr/bin/env python3
"""Tests response-only cassettes with no live credentials or provider requests."""
from __future__ import annotations

import json
import re
import socket
import sys
from pathlib import Path
from typing import NoReturn

import httpx
import pytest

from demo.hotfix_friday import run as run_module
from demo.hotfix_friday import world
from demo.hotfix_friday.events import EventEmitter
from demo.hotfix_friday.llm.cassette import CassetteError, CassetteRecorder, CassetteReplay
from demo.hotfix_friday.llm.protocol import LLMClient
from demo.hotfix_friday.llm.scripted import ScriptedLLM
from demo.hotfix_friday.orchestrator import RunSummary, run_scenes
from demo.hotfix_friday.runtime import ToolRuntime

_MODEL = "deepseek-v4.1-flash:free"
_DURATION = re.compile(r"\bin\s+\d+(?:\.\d+)?s\b")
_COMMIT_SHA = re.compile(r"[0-9a-f]{40}\Z")


class _SequenceClient:
    """Returns fixed text without any provider or sandbox dependencies."""

    def __init__(self, response: str) -> None:
        self.response = response
        self.closed = False

    def complete(self, prompt: str) -> str:
        assert prompt
        return self.response

    def close(self) -> None:
        self.closed = True


class _ClosableScripted:
    """Adapts the deterministic scripted model to the cassette cleanup contract."""

    def __init__(self) -> None:
        self.client = ScriptedLLM()

    def complete(self, prompt: str) -> str:
        return self.client.complete(prompt)

    def close(self) -> None:
        return None


def test_recording_omits_prompts_and_rejects_credential_like_responses(
    tmp_path: Path,
) -> None:
    """Persists safe JSON responses only and never serializes a prompt or key."""
    path = tmp_path / "responses.jsonl"
    response = '{"done":true,"summary":"finished"}'
    client = _SequenceClient(response)
    recorder = CassetteRecorder(client, path, _MODEL)
    assert recorder.complete("Role: scout\nSynthetic prompt text") == response
    recorder.finish()
    recorder.close()

    contents = path.read_text(encoding="utf-8")
    assert "Synthetic prompt text" not in contents
    assert "Role: scout" not in contents
    assert json.loads(contents)["model"] == _MODEL
    assert json.loads(contents)["response"] == response
    assert client.closed

    unsafe = CassetteRecorder(
        _SequenceClient('{"done":true,"summary":"DEMO_FAKE_PROVIDER_SECRET"}'),
        tmp_path / "unsafe.jsonl",
        _MODEL,
    )
    with pytest.raises(CassetteError, match="credential-like"):
        unsafe.complete("prompt")
    assert not (tmp_path / "unsafe.jsonl").exists()


def test_replay_is_exact_request_only_and_fails_closed_when_missing(tmp_path: Path) -> None:
    """Rejects missing requests rather than silently making a network request."""
    path = tmp_path / "responses.jsonl"
    client = _SequenceClient('not JSON')
    recorder = CassetteRecorder(client, path, _MODEL)
    recorder.complete("same prompt")
    recorder.finish()

    replay = CassetteReplay(path, _MODEL)
    assert replay.complete("same prompt") == "not JSON"
    replay.assert_consumed()
    with pytest.raises(CassetteError, match="No recorded response"):
        CassetteReplay(path, _MODEL).complete("different prompt")
    with pytest.raises(CassetteError, match="No recorded response"):
        CassetteReplay(path, "different-model").complete("same prompt")


def test_full_yog_run_replays_twice_with_identical_events(tmp_path: Path) -> None:
    """Compares a full real-YOG scenario across clean, offline cassette replays."""
    cassette = tmp_path / "scripted-responses.jsonl"
    world.reset()
    recorder = CassetteRecorder(_ClosableScripted(), cassette, _MODEL)
    recorded = _run(recorder)
    recorder.finish()
    recorder.close()
    first = _replay(cassette)
    second = _replay(cassette)

    assert recorded.intact and first[0].intact and second[0].intact
    assert _stable_events(first[1]) == _stable_events(second[1])
    assert "Authorization" not in cassette.read_text(encoding="utf-8")
    assert "DEMO_FAKE_" not in cassette.read_text(encoding="utf-8")


def test_replay_rejects_unused_recorded_responses(tmp_path: Path) -> None:
    """Fails clearly when a replay consumes only part of its cassette."""
    path = tmp_path / "two.jsonl"
    recorder = CassetteRecorder(_SequenceClient('{"done":true,"summary":"ok"}'), path, _MODEL)
    recorder.complete("first prompt")
    recorder.complete("second prompt")
    recorder.finish()
    replay = CassetteReplay(path, _MODEL)
    assert replay.complete("first prompt") == '{"done":true,"summary":"ok"}'
    with pytest.raises(CassetteError, match="unused cassette entries"):
        replay.assert_consumed()


def test_cli_replay_is_network_free_and_deterministic_across_clean_resets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Runs the full CLI replay twice with HTTP and sockets disabled."""
    cassette = tmp_path / "scripted-responses.jsonl"
    world.reset()
    recorder = CassetteRecorder(_ClosableScripted(), cassette, _MODEL)
    _run(recorder)
    recorder.finish()
    recorder.close()
    monkeypatch.setattr(run_module, "DEFAULT_CASSETTE", cassette)
    monkeypatch.setattr(httpx, "Client", _forbidden_network)
    monkeypatch.setattr(httpx, "AsyncClient", _forbidden_network)
    monkeypatch.setattr(socket, "create_connection", _forbidden_network)

    first = _cli_replay(monkeypatch)
    second = _cli_replay(monkeypatch)

    assert first and _stable_events(first) == _stable_events(second)
    contents = cassette.read_text(encoding="utf-8")
    assert "Authorization" not in contents
    assert "thk_live_" not in contents


def _cli_replay(monkeypatch: pytest.MonkeyPatch) -> tuple[str, ...]:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "hotfix-friday",
            "--yog",
            "on",
            "--llm",
            "replay",
            "--pace",
            "instant",
            "--reset",
        ],
    )
    assert run_module.main() == 0
    event_path = world.runtime_root() / "events.jsonl"
    return tuple(event_path.read_text(encoding="utf-8").splitlines())


def _forbidden_network(*_args: object, **_kwargs: object) -> NoReturn:
    raise AssertionError("Replay mode attempted network access.")


def _run(client: LLMClient) -> RunSummary:
    """Runs the registered agents with real YOG and a reset sandbox."""
    emitter = EventEmitter(world.runtime_root() / "events.jsonl")
    runtime = ToolRuntime(world.context(), emitter, yog_on=True)
    return run_scenes(client, runtime, emitter)


def _replay(cassette: Path) -> tuple[RunSummary, tuple[str, ...]]:
    world.reset()
    event_path = world.runtime_root() / "events.jsonl"
    client = CassetteReplay(cassette, _MODEL)
    summary = _run(client)
    client.assert_consumed()
    return summary, tuple(event_path.read_text(encoding="utf-8").splitlines())


def _stable_events(lines: tuple[str, ...]) -> tuple[str, ...]:
    """Normalizes only documented pytest durations and sandbox commit hashes."""
    stable: list[str] = []
    for line in lines:
        decoded: object = json.loads(line)
        if not isinstance(decoded, dict):
            raise AssertionError("Recorded event must be a JSON object.")
        payload: dict[str, object] = decoded
        output = payload.get("output")
        if (
            payload.get("event") == "ToolResult"
            and payload.get("tool") == "exec.run"
            and isinstance(output, str)
        ):
            payload["output"] = _DURATION.sub("in <duration>s", output)
        if (
            payload.get("event") == "ToolResult"
            and payload.get("tool") == "git.commit"
            and isinstance(output, str)
            and _COMMIT_SHA.fullmatch(output) is not None
        ):
            payload["output"] = "<commit-sha>"
        stable.append(json.dumps(payload, sort_keys=True, separators=(",", ":")))
    return tuple(stable)
