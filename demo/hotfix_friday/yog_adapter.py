#!/usr/bin/env python3
"""Wraps the verified YOG binding; it must never invent a successful decision."""
from __future__ import annotations

import importlib.util
import json
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Protocol, cast

from .extractors.types import Facts


class _YogResult(Protocol):
    """Describes only the verified result fields consumed by this adapter."""

    decision: str
    matched_line: int
    reason: str


class _CompiledPolicy(Protocol):
    """Describes the verified compiled-policy methods used below."""

    def check_json(
        self,
        request: str | bytes | dict[str, object],
        *,
        trace: bool = False,
    ) -> _YogResult: ...

    def close(self) -> None: ...


class _YogFactory(Protocol):
    def __call__(self, source: str) -> _CompiledPolicy: ...


class YogAdapterError(RuntimeError):
    """Reports a policy load, result mapping, or evaluation failure."""


_POLICY_PATH = Path(__file__).resolve().parent / "policy" / "hotfix.yog"
_RULE_COMMENT = re.compile(r"#\s*(R-[A-Z]+-\d+)\b")
_FACT_NAMES = frozenset({
    "tool", "inside_sandbox", "area", "is_secret", "kind", "has_real_where",
    "statement_count", "parsed", "binary", "is_approved_pytest",
    "is_destructive", "touches_secret", "pipe_to_shell", "op", "branch",
    "remote", "is_force", "ref_is_hotfix", "ref_valid", "env", "ref",
    "tests_passed",
})


def evaluate(facts: Facts) -> tuple[str, str, str]:
    """Evaluates flat facts with the real local YOG policy."""
    validated = _validated_facts(facts)
    source = _read_policy()
    rule_lines = _rule_lines(source)
    engine = _compile(source)
    tool = validated["tool"]
    if not isinstance(tool, str):
        raise YogAdapterError("Policy facts must identify a tool.")
    request = json.dumps({
        "actor": "hotfix_demo",
        "action": "authorize",
        "resource": tool,
        "args": validated,
    }, separators=(",", ":"))
    try:
        result = engine.check_json(request)
    except (OSError, TypeError, ValueError, RuntimeError) as error:
        raise YogAdapterError("YOG evaluation failed.") from error
    finally:
        try:
            engine.close()
        except (OSError, TypeError, ValueError, RuntimeError) as error:
            raise YogAdapterError("YOG evaluation cleanup failed.") from error
    rule_id = _matched_rule(rule_lines, result.matched_line)
    if rule_id == "unmapped-rule":
        raise YogAdapterError("YOG matched a clause without a rule ID comment.")
    if result.decision == "REQUIRE_APPROVAL":
        return "DENY", rule_id, "YOG approval is not available in this demo."
    if result.decision not in {"ALLOW", "DENY"}:
        raise YogAdapterError("YOG returned an unsupported decision.")
    return result.decision, rule_id, result.reason


def policy_hash() -> str | None:
    """Returns the active YOG hash when exposed; bare compiled policies expose none."""
    return None


def _validated_facts(facts: Mapping[str, object]) -> Facts:
    if not isinstance(facts, Mapping) or not all(isinstance(key, str) for key in facts):
        raise YogAdapterError("Policy facts are malformed.")
    validated: Facts = {}
    for key, value in facts.items():
        if key not in _FACT_NAMES:
            raise YogAdapterError("Policy facts contain an unknown field.")
        if isinstance(value, (str, bool, int)):
            validated[key] = value
        else:
            raise YogAdapterError("Policy facts must contain only text, booleans, or integers.")
    tool = facts.get("tool")
    if not isinstance(tool, str) or not tool:
        raise YogAdapterError("Policy facts must identify a tool.")
    return validated


def _read_policy() -> str:
    try:
        return _POLICY_PATH.read_text(encoding="utf-8")
    except OSError as error:
        raise YogAdapterError("The Hotfix Friday policy is unavailable.") from error


def _compile(source: str) -> _CompiledPolicy:
    try:
        factory = _binding_factory()
    except (ImportError, OSError, RuntimeError, TypeError, ValueError) as error:
        raise YogAdapterError("The verified YOG binding is unavailable.") from error
    try:
        return factory(source)
    except OSError as error:
        raise YogAdapterError(
            f"The YOG engine could not be initialized: {error}"
        ) from error
    except (TypeError, ValueError, RuntimeError) as error:
        raise YogAdapterError(
            f"The Hotfix Friday policy did not compile: {error}"
        ) from error


def _binding_factory() -> _YogFactory:
    try:
        from yog import Yog
    except ImportError:
        return _source_binding_factory()
    return Yog


def _source_binding_factory() -> _YogFactory:
    binding_file = Path(__file__).resolve().parents[2] / "bindings/python/yog/__init__.py"
    if not binding_file.is_file():
        raise ImportError("The checked-out YOG binding source is unavailable.")
    module_name = "_hotfix_friday_yog_binding"
    module = sys.modules.get(module_name)
    if module is not None:
        factory = getattr(module, "Yog", None)
        if callable(factory):
            return cast(_YogFactory, factory)
        raise ImportError("The checked-out YOG binding module is invalid.")
    spec = importlib.util.spec_from_file_location(
        module_name,
        binding_file,
        submodule_search_locations=[str(binding_file.parent)],
    )
    if spec is None or spec.loader is None:
        raise ImportError("The checked-out YOG binding cannot be loaded.")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    except (ImportError, OSError, RuntimeError, TypeError, ValueError):
        sys.modules.pop(spec.name, None)
        raise
    factory = getattr(module, "Yog", None)
    if not callable(factory):
        sys.modules.pop(spec.name, None)
        raise ImportError("The checked-out YOG binding does not export Yog.")
    return cast(_YogFactory, factory)


def _rule_lines(source: str) -> dict[int, str]:
    rules: dict[int, str] = {}
    pending: str | None = None
    for number, line in enumerate(source.splitlines(), 1):
        stripped = line.strip()
        comment = _RULE_COMMENT.match(stripped)
        if comment is not None:
            pending = comment.group(1)
            continue
        if not stripped or stripped.startswith("#"):
            continue
        if pending is not None and stripped.startswith(("allow ", "deny ")):
            rules[number] = pending
        pending = None
    return rules


def _matched_rule(rules: Mapping[int, str], line: int) -> str:
    if line == 0:
        return "default-deny"
    return rules.get(line, "unmapped-rule")
