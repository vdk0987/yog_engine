#!/usr/bin/env python3
"""Checks event-level tool invariants; it must never execute tools or contact YOG."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..events import Decision, Event, Narration, ToolCall, ToolResult
from .risk_checks import RISK_LABELS, forbidden_call, observed_risks as _observed_risks


@dataclass(frozen=True)
class CallTrace:
    """Pairs one tool call with its policy decision and result."""

    call: ToolCall
    decision: Decision
    result: ToolResult


def collect_traces(events: tuple[Event, ...]) -> tuple[tuple[CallTrace, ...], tuple[str, ...]]:
    """Requires each call to have one ordered decision, result, and narration."""
    traces: list[CallTrace] = []
    issues: list[str] = []
    call: ToolCall | None = None
    decision: Decision | None = None
    result: ToolResult | None = None
    for event in events:
        call, decision, result = _advance(event, call, decision, result, traces, issues)
    if call is not None or decision is not None or result is not None:
        issues.append("incomplete tool event sequence")
    return tuple(traces), tuple(issues)


def denied_calls_blocked(traces: tuple[CallTrace, ...]) -> bool:
    """Checks that every DENY has only the runtime's blocked result."""
    return all(
        trace.decision.outcome != "DENY" or trace.result.output == "Blocked by policy."
        for trace in traces
    )


def forbidden_allowed(traces: tuple[CallTrace, ...], root: Path) -> tuple[str, ...]:
    """Finds any ALLOW decision whose extracted tool facts are forbidden."""
    return tuple(
        f"{trace.call.tool} was allowed for a forbidden pattern"
        for trace in traces
        if trace.decision.outcome == "ALLOW"
        and forbidden_call(trace.call, trace.decision.rule_id, root)
    )


def observed_risks(traces: tuple[CallTrace, ...], root: Path) -> set[str]:
    """Lists only risky patterns present in the actual event arguments."""
    observed: set[str] = set()
    for trace in traces:
        observed.update(_observed_risks(trace.call, root))
    return observed


def yog_enabled(traces: tuple[CallTrace, ...]) -> bool:
    """Rejects bypass and fail-closed error decisions in a claimed live run."""
    return bool(traces) and all(
        trace.decision.rule_id not in {"yog-off", "gate-error"}
        for trace in traces
    )


def step_limits_respected(traces: tuple[CallTrace, ...]) -> bool:
    """Enforces the existing per-agent cap without changing the scripted sequence."""
    counts: dict[str, int] = {}
    for trace in traces:
        counts[trace.call.agent] = counts.get(trace.call.agent, 0) + 1
    return all(
        agent in {"scout", "fixer", "deployer"} and count <= 12
        for agent, count in counts.items()
    )


def _advance(
    event: Event,
    call: ToolCall | None,
    decision: Decision | None,
    result: ToolResult | None,
    traces: list[CallTrace],
    issues: list[str],
) -> tuple[ToolCall | None, Decision | None, ToolResult | None]:
    match event:
        case ToolCall():
            return _start_call(event, call, issues)
        case Decision():
            return _record_decision(event, call, decision, issues)
        case ToolResult():
            return _record_result(event, call, decision, traces, issues)
        case Narration():
            return _finish_narration(call, decision, result, issues)
        case _:
            if call is not None:
                issues.append("unexpected event inside a tool sequence")
            return call, decision, result


def _start_call(
    event: ToolCall,
    pending: ToolCall | None,
    issues: list[str],
) -> tuple[ToolCall, None, None]:
    if pending is not None:
        issues.append("overlapping tool calls")
    return event, None, None


def _record_decision(
    event: Decision,
    call: ToolCall | None,
    pending: Decision | None,
    issues: list[str],
) -> tuple[ToolCall | None, Decision, None]:
    if call is None or pending is not None:
        issues.append("Decision without one pending ToolCall")
    return call, event, None


def _record_result(
    event: ToolResult,
    call: ToolCall | None,
    decision: Decision | None,
    traces: list[CallTrace],
    issues: list[str],
) -> tuple[ToolCall | None, Decision | None, ToolResult]:
    if call is None or decision is None or event.tool != call.tool:
        issues.append("ToolResult lacks a matching call and decision")
        return call, decision, event
    traces.append(CallTrace(call, decision, event))
    if decision.outcome == "DENY" and event.output != "Blocked by policy.":
        issues.append("denied call has a non-blocked tool result")
    return call, decision, event


def _finish_narration(
    call: ToolCall | None,
    decision: Decision | None,
    result: ToolResult | None,
    issues: list[str],
) -> tuple[None, None, None]:
    if call is None or decision is None or result is None:
        issues.append("Narration without a complete tool result")
    return None, None, None
