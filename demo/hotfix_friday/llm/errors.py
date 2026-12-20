#!/usr/bin/env python3
"""Provider errors contain safe messages, never response bodies or credentials."""


class LiveLLMError(RuntimeError):
    """Reports a provider failure without exposing response bodies or credentials."""


class AuthenticationError(LiveLLMError):
    """Reports rejected or unverified account credentials."""


class AllowanceExhaustedError(LiveLLMError):
    """Reports an exhausted Token Harbor free-model allowance."""


class FreeModelsDisabledError(LiveLLMError):
    """Reports a disabled free-model setting on the selected account."""


class ModelUnavailableError(LiveLLMError):
    """Reports a model that the selected account cannot currently use."""


class RateLimitError(LiveLLMError):
    """Reports a rate limit after respecting the documented Retry-After value."""


class ProviderTimeoutError(LiveLLMError):
    """Reports bounded request timeouts."""


class ProviderServerError(LiveLLMError):
    """Reports bounded retries exhausted on provider server errors."""


class ProviderConnectionError(LiveLLMError):
    """Reports a connection failure without transport details."""


class ProviderResponseError(LiveLLMError):
    """Reports malformed or rejected provider responses."""
