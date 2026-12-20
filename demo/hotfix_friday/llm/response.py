#!/usr/bin/env python3
"""Validates Token Harbor response shapes without exposing provider payloads."""
from __future__ import annotations

from urllib.parse import urlsplit

import httpx

from .errors import ProviderResponseError

_MAX_RETRY_AFTER = 60


def validate_base_url(value: str) -> str:
    """Accepts only an HTTPS OpenAI-compatible endpoint ending in /v1."""
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or not parsed.path.rstrip("/").endswith("/v1")
    ):
        raise ValueError("Base URL must be an HTTPS OpenAI-compatible /v1 endpoint.")
    return value.rstrip("/")


def allowance_endpoint(base_url: str) -> str | None:
    """Returns the documented allowance endpoint only for Token Harbor's host."""
    parsed = urlsplit(base_url)
    if parsed.hostname != "tokenharbor.ai" or parsed.path.rstrip("/") != "/v1":
        return None
    return "https://tokenharbor.ai/api/cli/free-tier"


def retry_after(response: httpx.Response) -> int | None:
    """Reads a bounded integer Retry-After value documented in seconds."""
    value = response.headers.get("Retry-After", "")
    try:
        seconds = int(value)
    except ValueError:
        return None
    return seconds if 0 <= seconds <= _MAX_RETRY_AFTER else None


def retry_backoff(attempt: int) -> float:
    """Returns the fixed bounded delay used for transient timeout and 5xx retries."""
    return 0.5 * (2**attempt)


def parse_chat_response(
    response: httpx.Response,
) -> tuple[str, int | None, int | None, int | None]:
    """Validates one non-streaming OpenAI-compatible chat response."""
    payload = _response_object(response)
    choices = payload.get("choices")
    if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
        raise ProviderResponseError("Token Harbor returned a malformed chat response.")
    message = choices[0].get("message")
    if not isinstance(message, dict):
        raise ProviderResponseError("Token Harbor returned a malformed chat response.")
    content = message.get("content")
    if not isinstance(content, str):
        raise ProviderResponseError("Token Harbor returned a malformed chat response.")
    usage_value = payload.get("usage")
    usage = _object(usage_value) if usage_value is not None else {}
    return (
        content,
        _token_count(usage, "prompt_tokens"),
        _token_count(usage, "completion_tokens"),
        _token_count(usage, "total_tokens"),
    )


def parse_allowance(response: httpx.Response) -> tuple[bool, bool, list[str]]:
    """Validates fields documented by Token Harbor's free-tier status endpoint."""
    payload = _response_object(response)
    exhausted = payload.get("exhausted")
    enabled = payload.get("models_enabled")
    unavailable = payload.get("free_unavailable", False)
    models = payload.get("models")
    if (
        not isinstance(exhausted, bool)
        or not isinstance(enabled, bool)
        or not isinstance(unavailable, bool)
        or not isinstance(models, list)
        or not all(isinstance(model, str) for model in models)
    ):
        raise ProviderResponseError("Token Harbor returned a malformed allowance response.")
    return exhausted or unavailable, enabled, [model for model in models if isinstance(model, str)]


def _response_object(response: httpx.Response) -> dict[str, object]:
    try:
        value: object = response.json()
    except (ValueError, UnicodeError):
        raise ProviderResponseError("Token Harbor returned malformed JSON.") from None
    return _object(value)


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise ProviderResponseError("Token Harbor returned a malformed JSON object.")
    return {key: item for key, item in value.items()}


def _token_count(usage: dict[str, object], key: str) -> int | None:
    value = usage.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ProviderResponseError("Token Harbor returned malformed usage metadata.")
    return value
