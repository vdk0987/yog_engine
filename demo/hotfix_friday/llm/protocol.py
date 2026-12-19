#!/usr/bin/env python3
"""Defines the shared action protocol; Phase 5 providers must reuse its parser."""
from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Protocol


class ActionProtocolError(ValueError):
    """Reports invalid model output without including untrusted response text."""


@dataclass(frozen=True)
class Action:
    """Represents one strictly validated tool action or agent completion."""

    done: bool
    tool: str | None
    args: Mapping[str, str]
    summary: str | None = None


class LLMClient(Protocol):
    """Provides one raw JSON response for a prompt."""

    def complete(self, prompt: str) -> str:
        """Returns one untrusted response string."""
        ...


def parse_action(response: str, allowed_tools: frozenset[str]) -> Action:
    """Validates one JSON object and enforces the agent's exact tool allowlist."""
    payload = _decode_object(response)
    if type(payload.get("done")) is not bool:
        raise ActionProtocolError("Response must contain a boolean done field.")
    if payload["done"]:
        return _parse_completion(payload)
    return _parse_tool_action(payload, allowed_tools)


def _decode_object(response: str) -> dict[str, object]:
    if not isinstance(response, str):
        raise ActionProtocolError("Response must be JSON text.")
    try:
        decoder = json.JSONDecoder()
        payload, end = decoder.raw_decode(response.lstrip())
    except (json.JSONDecodeError, TypeError):
        raise ActionProtocolError("Response must contain exactly one JSON object.") from None
    if response.lstrip()[end:].strip() or not isinstance(payload, dict):
        raise ActionProtocolError("Response must contain exactly one JSON object.")
    return payload


def _parse_completion(payload: dict[str, object]) -> Action:
    summary_value = payload.get("summary")
    if set(payload) != {"done", "summary"} or not isinstance(summary_value, str):
        raise ActionProtocolError("Completion response fields are malformed.")
    summary = summary_value
    if not summary.strip():
        raise ActionProtocolError("Completion summary must not be empty.")
    return Action(True, None, MappingProxyType({}), summary)


def _parse_tool_action(
    payload: dict[str, object],
    allowed_tools: frozenset[str],
) -> Action:
    if set(payload) != {"tool", "args", "done"}:
        raise ActionProtocolError("Tool response fields are malformed.")
    tool = payload.get("tool")
    args = payload.get("args")
    if not isinstance(tool, str) or not tool or not isinstance(args, Mapping):
        raise ActionProtocolError("Tool response values are malformed.")
    if tool not in allowed_tools:
        raise ActionProtocolError("Tool is not in this agent's allowlist.")
    validated = _validated_args(args)
    return Action(False, tool, MappingProxyType(validated))


def _validated_args(args: Mapping[object, object]) -> dict[str, str]:
    validated: dict[str, str] = {}
    for key, value in args.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ActionProtocolError("Tool arguments must be a text mapping.")
        validated[key] = value
    return validated
