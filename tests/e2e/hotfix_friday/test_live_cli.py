#!/usr/bin/env python3
"""Tests explicit live selection and network approval without sending requests."""
from __future__ import annotations

import pytest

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
