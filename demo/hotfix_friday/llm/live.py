#!/usr/bin/env python3
"""Calls Token Harbor chat completions using only the shared text protocol."""
from __future__ import annotations

import os
import re
import time
from collections.abc import Callable
from typing import Literal

import httpx

from .credentials import Credential, load_credential
from .errors import (
    AllowanceExhaustedError,
    AuthenticationError,
    FreeModelsDisabledError,
    LiveLLMError,
    ModelUnavailableError,
    ProviderConnectionError,
    ProviderResponseError,
    ProviderServerError,
    ProviderTimeoutError,
    RateLimitError,
)
from .http_client import ProviderHttpClient
from .protocol import LLMClient
from .response import allowance_endpoint, parse_allowance, parse_chat_response, validate_base_url
from .usage import UsageTracker

__all__ = [
    "AllowanceExhaustedError",
    "AuthenticationError",
    "DEFAULT_MODEL",
    "FreeModelsDisabledError",
    "LiveLLM",
    "LiveLLMError",
    "ModelUnavailableError",
    "ProviderConnectionError",
    "ProviderResponseError",
    "ProviderServerError",
    "ProviderTimeoutError",
    "RateLimitError",
]


def configured_live_client(alias: str) -> tuple[LiveLLM, UsageTracker]:
    """Creates one live client from the explicitly selected alias and environment."""
    credential = load_credential(alias)
    model = os.environ.get("TOKEN_HARBOR_MODEL", DEFAULT_MODEL)
    base_url = os.environ.get("TOKEN_HARBOR_BASE_URL", _DEFAULT_BASE_URL)
    usage = UsageTracker(alias, model)
    return LiveLLM(credential, model, usage, base_url=base_url), usage

_DEFAULT_BASE_URL = "https://tokenharbor.ai/v1"
DEFAULT_MODEL = "deepseek-v4.1-flash:free"
_KEY_PATTERN = re.compile(r"\bthk_live_[A-Za-z0-9_-]{8,}\b")


class LiveLLM(LLMClient):
    """Implements the shared prompt-to-JSON-text protocol over HTTPX."""

    def __init__(
        self,
        credential: Credential,
        model: str,
        usage: UsageTracker,
        *,
        base_url: str = _DEFAULT_BASE_URL,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Creates one client bound to exactly one explicitly selected account."""
        self._base_url = validate_base_url(base_url)
        if not model or model != model.strip() or _KEY_PATTERN.search(model):
            raise ValueError("A valid model identifier is required.")
        if usage.account_alias != credential.alias or usage.model != model:
            raise ValueError("Usage metadata must match the selected account and model.")
        self._model = model
        self._usage = usage
        self._http = ProviderHttpClient(
            credential,
            usage,
            transport=transport,
            sleep=sleep,
            clock=clock,
        )

    def complete(self, prompt: str) -> str:
        """Returns provider content for validation by the shared action parser."""
        if not isinstance(prompt, str):
            raise TypeError("The live prompt must be text.")
        self._check_free_allowance()
        response, latency = self._http.request(
            "completion",
            "POST",
            f"{self._base_url}/chat/completions",
            {
                "model": self._model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0,
            },
        )
        _raise_for_status(response, "completion", latency, self._usage)
        try:
            content, input_tokens, output_tokens, total_tokens = parse_chat_response(response)
        except ProviderResponseError:
            self._record_malformed("completion", latency)
            raise
        self._usage.record(
            operation="completion",
            success=True,
            latency_ms=latency,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            total_tokens=total_tokens,
        )
        self._usage.set_health_status("ready")
        return content

    def close(self) -> None:
        """Closes the HTTP connection pool."""
        self._http.close()

    def _check_free_allowance(self) -> None:
        endpoint = allowance_endpoint(self._base_url)
        if not self._model.endswith(":free") or endpoint is None:
            return
        response, latency = self._http.request("allowance", "GET", endpoint)
        _raise_for_status(response, "allowance", latency, self._usage)
        try:
            exhausted, models_enabled, models = parse_allowance(response)
        except ProviderResponseError:
            self._record_malformed("allowance", latency)
            raise
        self._usage.record(operation="allowance", success=True, latency_ms=latency)
        if exhausted:
            self._block("allowance_exhausted")
            raise AllowanceExhaustedError("The selected account's free allowance is exhausted.")
        if not models_enabled:
            self._block("free_models_disabled")
            raise FreeModelsDisabledError("Free models are disabled for the selected account.")
        if self._model not in models:
            self._block("model_unavailable")
            raise ModelUnavailableError("The selected free model is not available to this account.")
        self._usage.set_health_status("ready")

    def _record_malformed(
        self,
        operation: Literal["completion", "allowance"],
        latency: float,
    ) -> None:
        self._usage.set_health_status("provider_error")
        self._usage.record(
            operation=operation,
            success=False,
            latency_ms=latency,
            error_category="malformed_response",
        )

    def _block(self, category: Literal[
        "allowance_exhausted",
        "free_models_disabled",
        "model_unavailable",
    ]) -> None:
        self._usage.set_health_status(category)
        self._usage.record_blocked(category)


def _raise_for_status(
    response: httpx.Response,
    operation: Literal["completion", "allowance"],
    latency: float,
    usage: UsageTracker,
) -> None:
    status = response.status_code
    if status < 400:
        return
    category = "authentication" if status in {401, 403} else f"http_{status}"
    usage.set_health_status(
        "authentication_failed" if status in {401, 403} else "provider_error",
    )
    usage.record(
        operation=operation,
        success=False,
        latency_ms=latency,
        error_category=category,
    )
    if status in {401, 403}:
        raise AuthenticationError("Token Harbor rejected the selected account.")
    raise ProviderResponseError(f"Token Harbor returned HTTP {status}.")
