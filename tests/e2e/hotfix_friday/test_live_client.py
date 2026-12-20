#!/usr/bin/env python3
"""Tests HTTP handling with an in-memory transport and no live credentials."""
from __future__ import annotations

import httpx
import pytest

from demo.hotfix_friday.llm.credentials import Credential
from demo.hotfix_friday.llm.live import (
    AllowanceExhaustedError,
    AuthenticationError,
    LiveLLM,
    ProviderResponseError,
    ProviderServerError,
    ProviderTimeoutError,
    RateLimitError,
)
from demo.hotfix_friday.llm.usage import UsageTracker

_BASE_URL = "https://tokenharbor.ai/v1"
_MODEL = "deepseek-v4.1-flash:free"
_Reply = tuple[int, object, dict[str, str]] | Exception


def _client(
    replies: list[_Reply],
    requests: list[httpx.Request],
    sleeps: list[float],
    *,
    allowance_status: int = 200,
    allowance_body: object | None = None,
) -> LiveLLM:
    pending = list(replies)

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path == "/api/cli/free-tier":
            body = _allowance() if allowance_body is None else allowance_body
            return _response(allowance_status, body)
        reply = pending.pop(0)
        if isinstance(reply, Exception):
            raise reply
        status, body, headers = reply
        return _response(status, body, headers)

    transport = httpx.MockTransport(handle)
    usage = UsageTracker("account_a", _MODEL)
    return LiveLLM(
        Credential("account_a", "thk_live_TEST_KEY_A"),
        _MODEL,
        usage,
        base_url=_BASE_URL,
        transport=transport,
        sleep=sleeps.append,
    )


def _response(
    status: int,
    body: object,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    if isinstance(body, str):
        return httpx.Response(status, content=body.encode(), headers=headers)
    return httpx.Response(status, json=body, headers=headers)


def _ok() -> tuple[int, object, dict[str, str]]:
    return 200, {
        "choices": [{"message": {"content": '{"done":true,"summary":"finished"}'}}],
        "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
    }, {}


def _allowance(*, exhausted: bool = False) -> dict[str, object]:
    return {
        "exhausted": exhausted,
        "free_unavailable": False,
        "models_enabled": True,
        "models": [_MODEL],
    }


def test_sends_openai_compatible_chat_and_tracks_returned_usage() -> None:
    """Uses the selected account and records only provider-returned token counts."""
    requests: list[httpx.Request] = []
    sleeps: list[float] = []
    client = _client([_ok()], requests, sleeps)
    try:
        response = client.complete("Role: scout\nReturn JSON.")
    finally:
        client.close()

    completion = requests[1]
    body = completion.read().decode()
    assert response == '{"done":true,"summary":"finished"}'
    assert completion.url.path == "/v1/chat/completions"
    assert completion.headers["Authorization"] == "Bearer thk_live_TEST_KEY_A"
    assert '"temperature":0' in body
    assert "tools" not in body
    assert client._usage.records[0].operation == "allowance"
    record = client._usage.records[1]
    assert record.input_tokens == 11 and record.output_tokens == 7
    assert record.total_tokens == 18 and record.success


def test_exhausted_allowance_stops_before_chat_completion() -> None:
    """Uses the documented account allowance endpoint and sends no completion."""
    requests: list[httpx.Request] = []
    client = _client(
        [_ok()],
        requests,
        [],
        allowance_body=_allowance(exhausted=True),
    )
    try:
        with pytest.raises(AllowanceExhaustedError):
            client.complete("safe sandbox prompt")
    finally:
        client.close()
    assert [request.url.path for request in requests] == ["/api/cli/free-tier"]
    assert "allowance_exhausted" in client._usage.summary()


def test_authentication_and_malformed_responses_fail_without_body_leaks() -> None:
    """Rejects authentication failures and malformed provider response bodies."""
    requests: list[httpx.Request] = []
    secret = "thk_live_TEST_KEY_A"
    auth_client = _client(
        [],
        requests,
        [],
        allowance_status=401,
        allowance_body={"error": secret},
    )
    try:
        with pytest.raises(AuthenticationError) as error:
            auth_client.complete("safe prompt")
    finally:
        auth_client.close()
    assert secret not in str(error.value)
    assert secret not in auth_client._usage.summary()

    requests.clear()
    malformed = _client([(200, "not-json", {})], requests, [])
    try:
        with pytest.raises(ProviderResponseError, match="malformed JSON") as error:
            malformed.complete("safe prompt")
    finally:
        malformed.close()
    assert "not-json" not in str(error.value)


def test_retry_after_is_respected_without_switching_credentials() -> None:
    """Retries one selected account only after the documented delay."""
    requests: list[httpx.Request] = []
    sleeps: list[float] = []
    client = _client(
        [(429, {"error": "limited"}, {"Retry-After": "2"}), _ok()],
        requests,
        sleeps,
    )
    try:
        client.complete("safe prompt")
    finally:
        client.close()
    completion_requests = [request for request in requests if request.url.path.endswith("completions")]
    assert sleeps == [2]
    assert len(completion_requests) == 2
    assert {request.headers["Authorization"] for request in requests} == {
        "Bearer thk_live_TEST_KEY_A",
    }
    assert sum(record.rate_limit_event for record in client._usage.records) == 1


def test_unbounded_retry_after_is_not_retried_early() -> None:
    """Stops rather than ignoring an excessive documented wait value."""
    requests: list[httpx.Request] = []
    client = _client([(429, {}, {"Retry-After": "120"})], requests, [])
    try:
        with pytest.raises(RateLimitError):
            client.complete("safe prompt")
    finally:
        client.close()
    assert len(requests) == 2


@pytest.mark.parametrize(
    "failure,error",
    (
        (httpx.ReadTimeout("simulated"), ProviderTimeoutError),
        ((503, {}, {}), ProviderServerError),
    ),
)
def test_timeouts_and_server_errors_have_bounded_retries(
    failure: _Reply,
    error: type[Exception],
) -> None:
    """Uses exactly three completion attempts before surfacing a transient failure."""
    requests: list[httpx.Request] = []
    sleeps: list[float] = []
    client = _client([failure, failure, failure], requests, sleeps)
    try:
        with pytest.raises(error):
            client.complete("safe prompt")
    finally:
        client.close()
    assert len([item for item in requests if item.url.path.endswith("completions")]) == 3
    assert sleeps == [0.5, 1.0]
    assert len(client._usage.records) == 4


def test_missing_usage_is_not_fabricated() -> None:
    """Leaves token fields absent when the provider omits usage metadata."""
    requests: list[httpx.Request] = []
    body = {"choices": [{"message": {"content": '{"done":true,"summary":"ok"}'}}]}
    client = _client([(200, body, {})], requests, [])
    try:
        client.complete("safe prompt")
    finally:
        client.close()
    record = client._usage.records[-1]
    assert record.input_tokens is None
    assert record.output_tokens is None
    assert record.total_tokens is None
