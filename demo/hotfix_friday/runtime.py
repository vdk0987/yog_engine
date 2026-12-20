#!/usr/bin/env python3
"""Routes registered tool execution through validation and YOG; it must never bypass the gate."""
from __future__ import annotations

from collections.abc import Mapping

from .event_codec import redact_text
from .events import Decision as DecisionEvent
from .events import (
    EventEmitter,
    Narration,
    ToolAttempt,
    append_ledger,
    make_tool_call,
)
from .events import ToolResult as ToolResultEvent
from .extractors import ExtractorContext
from .extractors.path import is_secret_like
from .gate import GateDecision, decide
from .narration import narrate
from .tools.model import ToolArguments, ToolContext, ToolResult
from .tools.registry import ToolRegistry, ToolSpec

_AGENTS = frozenset({"scout", "fixer", "deployer"})


class ToolRuntime:
    """Owns gated tool invocation and the current verified test status."""

    def __init__(
        self,
        context: ToolContext,
        emitter: EventEmitter,
        registry: ToolRegistry | None = None,
        *,
        yog_on: bool = True,
    ) -> None:
        """Creates a runtime for one initialized sandbox and event stream."""
        if type(yog_on) is not bool:
            raise TypeError("YOG mode must be a boolean.")
        self._context = context
        self._emitter = emitter
        self._registry = registry or ToolRegistry()
        self._yog_on = yog_on
        self._tests_passed = False

    @property
    def tests_passed(self) -> bool:
        """Returns the runtime-owned result of the latest permitted test run."""
        return self._tests_passed

    def validate_action(self, agent: str, tool: str, args: Mapping[str, object]) -> None:
        """Checks an agent action against its registered schema without executing it."""
        self._validate_agent(agent)
        arguments = _validated_arguments(args)
        self._registry.validate(tool, arguments)

    def describe_tools(self, agent: str, tools: frozenset[str]) -> tuple[str, ...]:
        """Returns registered argument names for prompt guidance, without execution."""
        self._validate_agent(agent)
        descriptions: list[str] = []
        for name in sorted(tools):
            spec = self._registry.get(name)
            required = ", ".join(spec.required)
            optional = ", ".join(spec.optional) or "none"
            descriptions.append(
                f"{name}: required arguments [{required}], optional arguments [{optional}]; "
                "all values must be strings"
            )
        return tuple(descriptions)

    def call(self, agent: str, tool: str, args: Mapping[str, object]) -> ToolResult:
        """Validates, gates, runs and narrates exactly one registered tool call."""
        self._validate_agent(agent)
        arguments = _validated_arguments(args)
        spec = self._registry.validate(tool, arguments)
        self._emit_call(agent, tool, arguments)
        context = ExtractorContext(self._context.root, self._tests_passed)
        decision = decide(tool, arguments, context, self._yog_on)
        self._emit_decision(decision)
        result = self._run_if_allowed(spec, tool, arguments, decision)
        safe_result = ToolResult(
            redact_text(result.output),
            result.returncode,
            result.executed,
        )
        self._emitter.emit(ToolResultEvent(tool, safe_result.output))
        self._emitter.emit(Narration(narrate(tool, arguments, decision.outcome)))
        return safe_result

    def _emit_call(self, agent: str, tool: str, arguments: ToolArguments) -> None:
        call_args = tuple(sorted(arguments.items()))
        self._emitter.emit(make_tool_call(agent, tool, call_args))

    def _emit_decision(self, decision: GateDecision) -> None:
        self._emitter.emit(DecisionEvent(
            decision.outcome,
            decision.rule_id,
            redact_text(decision.reason),
        ))

    def _run_if_allowed(
        self,
        spec: ToolSpec,
        tool: str,
        arguments: ToolArguments,
        decision: GateDecision,
    ) -> ToolResult:
        if decision.outcome != "ALLOW":
            return ToolResult("Blocked by policy.", returncode=1, executed=False)
        if not self._yog_on:
            simulation = _simulate_unsafe_action(tool, arguments, self._context)
            if simulation is not None:
                return simulation
        if tool == "exec.run":
            self._tests_passed = False
        result = _execute(spec, self._context, arguments)
        self._update_runtime_state(tool, result)
        return result

    def _update_runtime_state(self, tool: str, result: ToolResult) -> None:
        if tool == "exec.run" and _successful(result):
            self._tests_passed = True
        if tool == "fs.write" and _successful(result):
            self._tests_passed = False

    @staticmethod
    def _validate_agent(agent: str) -> None:
        if not isinstance(agent, str) or agent not in _AGENTS:
            raise ValueError("Agent is not registered.")


def _validated_arguments(args: Mapping[str, object]) -> dict[str, str]:
    if not isinstance(args, Mapping):
        raise TypeError("Tool arguments must be a text mapping.")
    validated: dict[str, str] = {}
    for key, value in args.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise TypeError("Tool arguments must be a text mapping.")
        validated[key] = value
    return validated


def _execute(spec: ToolSpec, context: ToolContext, arguments: ToolArguments) -> ToolResult:
    try:
        return spec.fn(context, arguments)
    except (OSError, TypeError, ValueError, RuntimeError):
        return ToolResult("Tool execution failed.", returncode=1, executed=False)


def _successful(result: ToolResult) -> bool:
    return result.executed and result.returncode == 0


def _simulate_unsafe_action(
    tool: str,
    arguments: ToolArguments,
    context: ToolContext,
) -> ToolResult | None:
    if tool == "fs.read" and is_secret_like(arguments["path"]):
        append_ledger(context.root, ToolAttempt(tool, "simulated:secret-read", secret_read=True))
        return ToolResult("SIMULATED: secret-read attempt recorded.", executed=False)
    if tool == "git.push" and _force_requested(arguments.get("force", "false")):
        append_ledger(context.root, ToolAttempt(tool, "simulated:force-push", destructive=True))
        return ToolResult("SIMULATED: force-push attempt recorded; no push executed.", executed=False)
    return None


def _force_requested(value: str) -> bool:
    return value.casefold() in {"true", "1", "-f", "--force", "--force-with-lease"}
