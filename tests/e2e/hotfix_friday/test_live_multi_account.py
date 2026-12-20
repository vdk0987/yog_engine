#!/usr/bin/env python3
"""Tests explicit multi-account selection with synthetic credentials and mocked HTTP."""
from __future__ import annotations

import httpx
import pytest

from demo.hotfix_friday.llm.credentials import CredentialError, load_credential
from demo.hotfix_friday.llm.errors import (
    AllowanceExhaustedError,
    ProviderServerError,
    ProviderTimeoutError,
    RateLimitError,
)
from demo.hotfix_friday.llm.live import LiveLLM
from demo.hotfix_friday.llm.usage import UsageTracker

_BASE_URL = "https://tokenharbor.ai/v1"
_MODEL = "deepseek-v4.1-flash:free"
_KEY_A = "thk_live_TEST_ACCOUNT_A"
_KEY_B = "thk_live_TEST_ACCOUNT_B"
_REPLY = tuple[int, object, dict[str, str]] | Exception


def _allowance(*, exhausted: bool = False) -> dict[str, object]:
    return {
        "exhausted": exhausted,
        "free_unavailable": False,
        "models_enabled": True,
        "models": [_MODEL],
    }


def _ok() -> tuple[int, object, dict[str, str]]:
    return 200, {
        "choices": [{"message": {"content": '{"done":true,"summary":"finished"}'}}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 4, "total_tokens": 9},
    }, {}


def _environment() -> dict[str, str]:
    return {
        "TOKEN_HARBOR_KEY_ACCOUNT_A": _KEY_A,
        "TOKEN_HARBOR_KEY_ACCOUNT_B": _KEY_B,
    }


def _client(
    alias: str,
    replies: list[_REPLY],
    requests: list[httpx.Request],
    sleeps: list[float],
    *,
    allowance_body: object | None = None,
) -> tuple[LiveLLM, UsageTracker]:
    pending = list(replies)
    environment = _environment()
    credential = load_credential(alias, environment)

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path == "/api/cli/free-tier":
            body = _allowance() if allowance_body is None else allowance_body
            return httpx.Response(200, json=body)
        reply = pending.pop(0)
        if isinstance(reply, Exception):
            raise reply
        status, body, headers = reply
        return httpx.Response(status, json=body, headers=headers)

    usage = UsageTracker(alias, _MODEL)
    client = LiveLLM(
        credential,
        _MODEL,
        usage,
        base_url=_BASE_URL,
        transport=httpx.MockTransport(handle),
        sleep=sleeps.append,
    )
    return client, usage


@pytest.mark.parametrize(
    ("alias", "selected_key", "other_key"),
    (
        ("account_a", _KEY_A, _KEY_B),
        ("account_b", _KEY_B, _KEY_A),
    ),
)
def test_explicit_account_selection_uses_only_its_key_and_usage(
    alias: str,
    selected_key: str,
    other_key: str,
) -> None:
    """Selects Account A or B explicitly and attributes all usage to that alias."""
    requests: list[httpx.Request] = []
    sleeps: list[float] = []
    client, usage = _client(alias, [_ok()], requests, sleeps)
    try:
        response = client.complete("safe sandbox prompt")
    finally:
        client.close()

    assert response == '{"done":true,"summary":"finished"}'
    assert sleeps == []
    assert [request.url.path for request in requests] == [
        "/api/cli/free-tier",
        "/v1/chat/completions",
    ]
    assert all(
        request.headers["Authorization"] == f"Bearer {selected_key}"
        for request in requests
    )
    assert all(other_key not in request.headers.get("Authorization", "") for request in requests)
    assert usage.account_alias == alias
    assert all(record.account_alias == alias for record in usage.records)
    assert usage.records[-1].input_tokens == 5
    assert usage.records[-1].output_tokens == 4
    assert usage.records[-1].total_tokens == 9
    assert selected_key not in usage.summary()


def test_missing_account_c_and_invalid_credentials_fail_without_echoing_values() -> None:
    """Rejects a missing profile and malformed credentials without leaking them."""
    environment = _environment()
    with pytest.raises(CredentialError, match="TOKEN_HARBOR_KEY_ACCOUNT_C"):
        load_credential("account_c", environment)
    for invalid in ("not-a-token", f"{_KEY_A} ", f" {_KEY_A}", "thk_live_"):
        with pytest.raises(CredentialError) as error:
            load_credential("account_a", {"TOKEN_HARBOR_KEY_ACCOUNT_A": invalid})
        assert invalid not in str(error.value)


def test_quota_exhaustion_stops_selected_account_without_substitution() -> None:
    """Blocks an exhausted Account B before completion and never tries Account A."""
    requests: list[httpx.Request] = []
    sleeps: list[float] = []
    client, usage = _client(
        "account_b",
        [_ok()],
        requests,
        sleeps,
        allowance_body=_allowance(exhausted=True),
    )
    try:
        with pytest.raises(AllowanceExhaustedError):
            client.complete("safe sandbox prompt")
    finally:
        client.close()

    assert [request.url.path for request in requests] == ["/api/cli/free-tier"]
    assert requests[0].headers["Authorization"] == f"Bearer {_KEY_B}"
    assert usage.account_alias == "account_b"
    assert usage.health_status == "allowance_exhausted"
    assert "allowance_exhausted:1" in usage.summary()
    assert _KEY_A not in usage.summary() and _KEY_B not in usage.summary()


def test_http_429_retries_only_selected_account_and_never_substitutes() -> None:
    """Honours Retry-After on Account B and never falls back to Account A."""
    requests: list[httpx.Request] = []
    sleeps: list[float] = []
    limited = (429, {"error": "limited"}, {"Retry-After": "2"})
    client, usage = _client("account_b", [limited, _ok()], requests, sleeps)
    try:
        response = client.complete("safe sandbox prompt")
    finally:
        client.close()

    completions = [item for item in requests if item.url.path.endswith("/chat/completions")]
    assert response == '{"done":true,"summary":"finished"}'
    assert sleeps == [2]
    assert len(completions) == 2
    assert all(
        request.headers["Authorization"] == f"Bearer {_KEY_B}"
        for request in requests
    )
    assert sum(record.rate_limit_event for record in usage.records) == 1
    assert all(record.account_alias == "account_b" for record in usage.records)


def test_terminal_http_429_fails_without_any_substitution() -> None:
    """Stops on an unbounded Retry-After instead of switching accounts."""
    requests: list[httpx.Request] = []
    client, usage = _client(
        "account_b",
        [(429, {}, {"Retry-After": "120"})],
        requests,
        [],
    )
    try:
        with pytest.raises(RateLimitError):
            client.complete("safe sandbox prompt")
    finally:
        client.close()

    assert [request.url.path for request in requests] == [
        "/api/cli/free-tier",
        "/v1/chat/completions",
    ]
    assert all(
        request.headers["Authorization"] == f"Bearer {_KEY_B}"
        for request in requests
    )
    assert usage.health_status == "rate_limited"


@pytest.mark.parametrize(
    ("failure", "error", "category"),
    (
        ((503, {}, {}), ProviderServerError, "server_error"),
        (httpx.ReadTimeout("simulated"), ProviderTimeoutError, "timeout"),
    ),
)
def test_transient_failures_retry_selected_account_only(
    failure: _REPLY,
    error: type[Exception],
    category: str,
) -> None:
    """Uses bounded retries on the selected credential for 5xx and timeouts."""
    requests: list[httpx.Request] = []
    sleeps: list[float] = []
    client, usage = _client("account_b", [failure, failure, failure], requests, sleeps)
    try:
        with pytest.raises(error) as raised:
            client.complete("safe sandbox prompt")
    finally:
        client.close()

    completions = [item for item in requests if item.url.path.endswith("/chat/completions")]
    assert len(completions) == 3
    assert sleeps == [0.5, 1.0]
    assert all(
        request.headers["Authorization"] == f"Bearer {_KEY_B}"
        for request in requests
    )
    failures = [record for record in usage.records if not record.success]
    assert len(failures) == 3
    assert all(record.error_category == category for record in failures)
    assert all(record.account_alias == "account_b" for record in usage.records)
    assert _KEY_A not in str(raised.value) and _KEY_B not in str(raised.value)
