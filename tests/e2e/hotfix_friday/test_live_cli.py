#!/usr/bin/env python3
"""Tests explicit live selection and network approval without sending requests."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import NoReturn

import pytest

from demo.hotfix_friday import run as run_module
from demo.hotfix_friday import world
from demo.hotfix_friday.llm.cassette import CassetteRecorder, CassetteReplay
from demo.hotfix_friday.llm.live import LiveLLM
from demo.hotfix_friday.llm.scripted import ScriptedLLM
from demo.hotfix_friday.run import _create_client, build_parser


def test_scripted_remains_the_default_and_needs_no_account() -> None:
    """Preserves the default offline regression client."""
    parser = build_parser()
    options = parser.parse_args([])
    client, usage = _create_client(options, parser)
    assert isinstance(client, ScriptedLLM)
    assert usage is None


def test_live_requires_explicit_network_approval_and_account_alias() -> None:
    """Rejects live selection before constructing a network client if incomplete."""
    parser = build_parser()
    with pytest.raises(SystemExit):
        _create_client(parser.parse_args(["--llm", "live", "--account", "account_a"]), parser)
    with pytest.raises(SystemExit):
        _create_client(parser.parse_args(["--llm", "live", "--approve-network"]), parser)
    with pytest.raises(SystemExit):
        _create_client(
            parser.parse_args([
                "--yog",
                "off",
                "--llm",
                "live",
                "--account",
                "account_a",
                "--approve-network",
            ]),
            parser,
        )


def test_explicit_alias_builds_client_without_sending_a_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Loads only the chosen local alias and keeps construction network-free."""
    monkeypatch.setenv("TOKEN_HARBOR_KEY_ACCOUNT_A", "thk_live_TEST_A")
    monkeypatch.setenv("TOKEN_HARBOR_KEY_ACCOUNT_B", "thk_live_TEST_B")
    parser = build_parser()
    options = parser.parse_args(
        ["--llm", "live", "--account", "account_b", "--approve-network"],
    )
    client, usage = _create_client(options, parser)
    assert isinstance(client, LiveLLM)
    assert usage is not None
    assert "thk_live_TEST_B" not in repr(client)
    client.close()


def test_cli_stage_selects_only_the_requested_agents(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Runs the Scout-only stage through the normal scripted CLI without live calls."""
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "hotfix-friday",
            "--yog",
            "on",
            "--llm",
            "scripted",
            "--stage",
            "scout",
            "--pace",
            "instant",
            "--reset",
            "--out",
            "scout-stage.jsonl",
        ],
    )
    assert run_module.main() == 0
    event_path = world.runtime_root() / "scout-stage.jsonl"
    rows = [json.loads(line) for line in event_path.read_text(encoding="utf-8").splitlines()]
    scenes = [row["scene"] for row in rows if row["event"] == "SceneStart"]
    agents = {row["agent"] for row in rows if row["event"] == "ToolCall"}
    assert scenes == ["SCOUT", "RESULT"]
    assert agents == {"scout"}


def test_replay_client_loads_only_the_cassette_and_never_uses_http(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Uses the offline replay mode without a credential or HTTP client."""
    cassette = tmp_path / "responses.jsonl"
    recorder = CassetteRecorder(
        _RecordedClient(),
        cassette,
        "deepseek-v4.1-flash:free",
    )
    recorder.complete("Role: scout\nprompt")
    recorder.finish()
    monkeypatch.setattr(run_module, "DEFAULT_CASSETTE", cassette)
    monkeypatch.setattr("httpx.Client", _unexpected_http_client)
    options = build_parser().parse_args(["--llm", "replay"])

    client, usage = _create_client(options, build_parser())

    assert isinstance(client, CassetteReplay)
    assert usage is None
    assert client.complete("Role: scout\nprompt") == '{"done":true,"summary":"finished"}'
    client.assert_consumed()


class _RecordedClient:
    """Provides one fixed JSON response without a network dependency."""

    def complete(self, prompt: str) -> str:
        assert prompt
        return '{"done":true,"summary":"finished"}'

    def close(self) -> None:
        return None


def _unexpected_http_client(*_args: object, **_kwargs: object) -> NoReturn:
    raise AssertionError("Replay must not construct an HTTP client.")
