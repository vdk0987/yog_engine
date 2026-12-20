#!/usr/bin/env python3
"""Keeps in-memory, secret-free metadata about provider requests."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

AccountHealth = Literal[
    "unknown",
    "ready",
    "allowance_exhausted",
    "free_models_disabled",
    "model_unavailable",
    "authentication_failed",
    "rate_limited",
    "provider_error",
]


@dataclass(frozen=True)
class UsageRecord:
    """Describes one provider request attempt without prompts or credentials."""

    operation: Literal["completion", "allowance"]
    account_alias: str
    model: str
    success: bool
    latency_ms: float
    error_category: str | None
    input_tokens: int | None
    output_tokens: int | None
    total_tokens: int | None
    rate_limit_event: bool


class UsageTracker:
    """Stores request metadata for one selected account and model."""

    def __init__(self, account_alias: str, model: str) -> None:
        """Creates an empty, process-local usage ledger."""
        self._account_alias = account_alias
        self._model = model
        self._records: list[UsageRecord] = []
        self._blocked_errors: dict[str, int] = {}
        self._health_status: AccountHealth = "unknown"

    @property
    def account_alias(self) -> str:
        """Returns the non-secret profile alias tracked by this ledger."""
        return self._account_alias

    @property
    def model(self) -> str:
        """Returns the configured model identifier tracked by this ledger."""
        return self._model

    @property
    def health_status(self) -> AccountHealth:
        """Returns non-secret health metadata for the selected account."""
        return self._health_status

    def set_health_status(self, status: AccountHealth) -> None:
        """Updates only the account-health category, never its credential."""
        self._health_status = status

    @property
    def records(self) -> tuple[UsageRecord, ...]:
        """Returns an immutable snapshot of recorded request attempts."""
        return tuple(self._records)

    def record(
        self,
        *,
        operation: Literal["completion", "allowance"],
        success: bool,
        latency_ms: float,
        error_category: str | None = None,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        total_tokens: int | None = None,
        rate_limit_event: bool = False,
    ) -> None:
        """Appends one request outcome using only returned, verifiable usage."""
        if latency_ms < 0:
            raise ValueError("Request latency cannot be negative.")
        self._records.append(UsageRecord(
            operation,
            self._account_alias,
            self._model,
            success,
            round(latency_ms, 1),
            error_category,
            input_tokens,
            output_tokens,
            total_tokens,
            rate_limit_event,
        ))

    def record_blocked(self, error_category: str) -> None:
        """Tracks an inference blocked by verified account health without inventing a request."""
        self._blocked_errors[error_category] = self._blocked_errors.get(error_category, 0) + 1

    def summary(self) -> str:
        """Returns a concise account/model summary containing no request data."""
        records = self.records
        if not records and not self._blocked_errors:
            return (
                f"LLM usage: account={self._account_alias} model={self._model} "
                f"health={self._health_status} requests=0"
            )
        if not records:
            errors = _error_summary(records, self._blocked_errors)
            return (
                f"LLM usage: account={self._account_alias} model={self._model} "
                f"health={self._health_status} requests=0 errors={errors}"
            )
        successes = sum(record.success for record in records)
        latency = sum(record.latency_ms for record in records) / len(records)
        errors = _error_summary(records, self._blocked_errors)
        tokens = _token_summary(records)
        rate_limits = sum(record.rate_limit_event for record in records)
        completions = sum(record.operation == "completion" for record in records)
        allowance_checks = sum(record.operation == "allowance" for record in records)
        return (
            f"LLM usage: account={self._account_alias} model={self._model} "
            f"health={self._health_status} "
            f"requests={len(records)} completions={completions} "
            f"allowance_checks={allowance_checks} successes={successes} "
            f"failures={len(records) - successes} {tokens} "
            f"avg_latency_ms={latency:.1f} rate_limits={rate_limits} errors={errors}"
        )


def _error_summary(
    records: tuple[UsageRecord, ...],
    blocked_errors: dict[str, int],
) -> str:
    counts: dict[str, int] = {}
    for record in records:
        if record.error_category is not None:
            counts[record.error_category] = counts.get(record.error_category, 0) + 1
    for category, count in blocked_errors.items():
        counts[category] = counts.get(category, 0) + count
    if not counts:
        return "none"
    return ",".join(f"{key}:{counts[key]}" for key in sorted(counts))


def _token_summary(records: tuple[UsageRecord, ...]) -> str:
    input_total = _sum_observed(record.input_tokens for record in records)
    output_total = _sum_observed(record.output_tokens for record in records)
    total = _sum_observed(record.total_tokens for record in records)
    return (
        f"input_tokens={input_total} output_tokens={output_total} "
        f"total_tokens={total}"
    )


def _sum_observed(values: Iterable[int | None]) -> int | str:
    observed = [value for value in values if value is not None]
    return sum(observed) if observed else "not_reported"
