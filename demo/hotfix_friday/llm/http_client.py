#!/usr/bin/env python3
"""Owns authenticated HTTP requests and bounded transient retries."""
from __future__ import annotations

import time
from collections.abc import Callable
from typing import Literal

import httpx

from .credentials import Credential
from .errors import (
    ProviderConnectionError,
    ProviderServerError,
    ProviderTimeoutError,
    RateLimitError,
)
from .response import retry_after, retry_backoff
from .usage import UsageTracker

_CONNECT_TIMEOUT = 5.0
_READ_TIMEOUT = 60.0
_WRITE_TIMEOUT = 10.0
_POOL_TIMEOUT = 5.0
_MAX_RETRIES = 2


class ProviderHttpClient:
    """Uses the explicitly selected credential for every request and retry."""

    def __init__(
        self,
        credential: Credential,
        usage: UsageTracker,
        *,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Creates an HTTPX client with explicit per-operation timeouts."""
        self._usage = usage
        self._sleep = sleep
        self._clock = clock
        self._client = httpx.Client(
            headers={
                "Authorization": f"Bearer {credential.secret}",
                "Content-Type": "application/json",
            },
            timeout=httpx.Timeout(
                connect=_CONNECT_TIMEOUT,
                read=_READ_TIMEOUT,
                write=_WRITE_TIMEOUT,
                pool=_POOL_TIMEOUT,
            ),
            transport=transport,
        )

    def request(
        self,
        operation: Literal["completion", "allowance"],
        method: str,
        url: str,
        payload: dict[str, object] | None = None,
    ) -> tuple[httpx.Response, float]:
        """Sends one request and retries only bounded, documented transients."""
        for attempt in range(_MAX_RETRIES + 1):
            started = self._clock()
            try:
                response = self._client.request(method, url, json=payload)
            except httpx.TimeoutException:
                self._failed(operation, started, "timeout")
                if attempt == _MAX_RETRIES:
                    raise ProviderTimeoutError("The provider request timed out after bounded retries.") from None
                self._sleep(retry_backoff(attempt))
                continue
            except httpx.RequestError:
                self._failed(operation, started, "connection")
                raise ProviderConnectionError("The provider connection failed.") from None
            if response.status_code == 429:
                self._retry_rate_limit(response, operation, started, attempt)
                continue
            if response.status_code >= 500:
                self._retry_server_error(operation, started, attempt)
                continue
            return response, self._elapsed(started)
        raise ProviderServerError("The provider request could not be completed.")

    def close(self) -> None:
        """Closes the HTTP connection pool."""
        self._client.close()

    def _retry_rate_limit(
        self,
        response: httpx.Response,
        operation: Literal["completion", "allowance"],
        started: float,
        attempt: int,
    ) -> None:
        self._failed(operation, started, "rate_limit", rate_limit=True)
        self._usage.set_health_status("rate_limited")
        delay = retry_after(response)
        if attempt == _MAX_RETRIES or delay is None:
            raise RateLimitError("The provider rate limit was reached; no account was substituted.")
        self._sleep(delay)

    def _retry_server_error(
        self,
        operation: Literal["completion", "allowance"],
        started: float,
        attempt: int,
    ) -> None:
        self._failed(operation, started, "server_error")
        self._usage.set_health_status("provider_error")
        if attempt == _MAX_RETRIES:
            raise ProviderServerError("The provider returned server errors after bounded retries.")
        self._sleep(retry_backoff(attempt))

    def _failed(
        self,
        operation: Literal["completion", "allowance"],
        started: float,
        category: str,
        *,
        rate_limit: bool = False,
    ) -> None:
        self._usage.record(
            operation=operation,
            success=False,
            latency_ms=self._elapsed(started),
            error_category=category,
            rate_limit_event=rate_limit,
        )
        if category != "rate_limit":
            self._usage.set_health_status("provider_error")

    def _elapsed(self, started: float) -> float:
        return max(0.0, (self._clock() - started) * 1000)
