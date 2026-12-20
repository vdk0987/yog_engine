#!/usr/bin/env python3
"""Tests the harmless connection probe without network access or sandbox tools."""
from __future__ import annotations

from rich.console import Console

import pytest

from demo.hotfix_friday.llm.protocol import LLMClient
from demo.hotfix_friday.llm.usage import UsageTracker
from demo.hotfix_friday.scripts import check_connection
from demo.hotfix_friday.scripts.check_connection import (
    ConnectionProbeError,
    main,
    run_probe,
    validate_probe_response,
)


class _ProbeClient(LLMClient):
    """Records one fixed probe prompt and returns a controlled response."""

    def __init__(self, response: str) -> None:
        self.response = response
        self.prompts: list[str] = []
        self.closed = False

    def complete(self, prompt: str) -> str:
        self.prompts.append(prompt)
        return self.response

    def close(self) -> None:
        self.closed = True


def test_probe_sends_one_fixed_harmless_json_prompt_and_reports_usage() -> None:
    """Requests no tools and reports only the configured model and counters."""
    client = _ProbeClient('{"status":"ok"}')
    usage = UsageTracker("account_a", "synthetic-model")
    usage.record(
        operation="completion",
        success=True,
        latency_ms=21.5,
        input_tokens=3,
        output_tokens=2,
        total_tokens=5,
    )
    console = Console(record=True, force_terminal=False)
    run_probe(client, usage, console)

    output = console.export_text()
    assert len(client.prompts) == 1
    assert "{" in client.prompts[0] and "status" in client.prompts[0]
    assert "fs.read" not in client.prompts[0] and "tool" not in client.prompts[0]
    assert "model=synthetic-model" in output and "latency_ms=21.5" in output
    assert "input_tokens=3" in output and "output_tokens=2" in output and "total_tokens=5" in output


@pytest.mark.parametrize(
    "response",
    (
        "not JSON",
        '{"status":"failed"}',
        '{"status":"ok","extra":true}',
        '{"status":"bad","status":"ok"}',
        '{"status":"ok"} extra',
    ),
)
def test_probe_rejects_malformed_or_unexpected_response(response: str) -> None:
    """Fails closed without echoing provider content."""
    with pytest.raises(ConnectionProbeError):
        validate_probe_response(response)


def test_probe_requires_explicit_approval_before_loading_credentials() -> None:
    """Stops before any client construction or provider request without approval."""
    with pytest.raises(SystemExit):
        main(["--account", "account_a"])


def test_probe_cli_reports_only_safe_metadata_and_closes_client(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Runs the approved probe path with a fake client and no sandbox tools."""
    usage = UsageTracker("account_a", "synthetic-model")
    client = _UsageProbeClient('{"status":"ok"}', usage)
    monkeypatch.setattr(
        check_connection,
        "configured_live_client",
        lambda alias: (client, usage),
    )
    assert main(["--account", "account_a", "--approve-network"]) == 0
    output = capsys.readouterr().out
    assert "Connectivity PASS: model=synthetic-model" in output
    assert "latency_ms=12.5" in output
    assert "input_tokens=3 output_tokens=2 total_tokens=5" in output
    assert "thk_live_" not in output
    assert client.closed and len(client.prompts) == 1


class _UsageProbeClient(_ProbeClient):
    """Records one successful synthetic request for CLI report tests."""

    def __init__(self, response: str, usage: UsageTracker) -> None:
        super().__init__(response)
        self._usage = usage

    def complete(self, prompt: str) -> str:
        response = super().complete(prompt)
        self._usage.record(
            operation="completion",
            success=True,
            latency_ms=12.5,
            input_tokens=3,
            output_tokens=2,
            total_tokens=5,
        )
        return response


def test_probe_cli_fails_clearly_on_unexpected_provider_response(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Returns nonzero without echoing the provider body when validation fails."""
    client = _ProbeClient('{"status":"unexpected-secret-value"}')
    usage = UsageTracker("account_a", "synthetic-model")
    monkeypatch.setattr(
        check_connection,
        "configured_live_client",
        lambda alias: (client, usage),
    )
    assert main(["--account", "account_a", "--approve-network"]) == 1
    output = capsys.readouterr().out
    assert "Connectivity failed" in output
    assert "unexpected-secret-value" not in output
    assert client.closed
