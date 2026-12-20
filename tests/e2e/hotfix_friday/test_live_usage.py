#!/usr/bin/env python3
"""Tests in-memory usage and account health metadata without secret storage."""
from __future__ import annotations

from demo.hotfix_friday.llm.usage import UsageTracker


def test_usage_summary_reports_only_observed_counts_and_account_health() -> None:
    """Aggregates recorded counters and leaves absent provider usage unreported."""
    tracker = UsageTracker("account_a", "deepseek-v4.1-flash:free")
    tracker.record(
        operation="allowance",
        success=True,
        latency_ms=3.0,
    )
    tracker.record(
        operation="completion",
        success=True,
        latency_ms=17.2,
        input_tokens=12,
        output_tokens=5,
        total_tokens=17,
    )
    tracker.set_health_status("ready")

    summary = tracker.summary()
    assert "account=account_a" in summary
    assert "requests=2 completions=1 allowance_checks=1" in summary
    assert "input_tokens=12 output_tokens=5 total_tokens=17" in summary
    assert "health=ready" in summary
    assert "thk_live_" not in summary


def test_missing_usage_values_are_not_replaced_with_zero() -> None:
    """Does not fabricate token usage when a provider omits its usage object."""
    tracker = UsageTracker("account_b", "deepseek-v4.1-flash:free")
    tracker.record(operation="completion", success=True, latency_ms=1.0)
    assert "input_tokens=not_reported" in tracker.summary()
    assert "output_tokens=not_reported" in tracker.summary()
    assert "total_tokens=not_reported" in tracker.summary()
