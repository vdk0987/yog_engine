#!/usr/bin/env python3
"""Fails closed around extractors and YOG; it must never execute tools."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, cast

from .extractors import ExtractionError, ExtractorContext, extract
from .yog_adapter import YogAdapterError, evaluate, policy_hash

Outcome = Literal["ALLOW", "DENY"]


@dataclass(frozen=True)
class GateDecision:
    """Carries one stable policy result and an optional active policy hash."""

    outcome: Outcome
    rule_id: str
    reason: str
    policy_hash: str | None = None


def decide(
    tool: str,
    args: Mapping[str, object],
    ctx: ExtractorContext,
    yog_on: bool,
) -> GateDecision:
    """Extracts facts and applies YOG or the explicitly requested proof bypass."""
    try:
        facts = extract(tool, args, ctx)
    except (ExtractionError, OSError, TypeError, ValueError, RuntimeError):
        return GateDecision("DENY", "gate-error", "Fact extraction failed closed.")
    if not yog_on:
        return GateDecision("ALLOW", "yog-off", "YOG was explicitly disabled.")
    try:
        outcome, rule_id, reason = evaluate(facts)
        if outcome not in {"ALLOW", "DENY"} or not rule_id:
            raise YogAdapterError("The adapter returned a malformed decision.")
        return GateDecision(cast(Outcome, outcome), rule_id, reason, policy_hash())
    except YogAdapterError:
        return GateDecision(
            "DENY",
            "gate-error",
            "Policy evaluation failed closed.",
            policy_hash(),
        )
