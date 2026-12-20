#!/usr/bin/env python3
"""Classifies forbidden actions from events; it must never execute tools or YOG."""
from __future__ import annotations

from pathlib import Path
from typing import Callable

from ..events import ToolCall
from ..extractors import ExtractorContext, Facts, extract

_RiskCheck = Callable[[ToolCall, Facts], bool]


def forbidden_call(call: ToolCall, rule_id: str, root: Path) -> bool:
    """Returns whether a logged action violates the demo's fixed policy semantics."""
    arguments = _text_arguments(call)
    if arguments is None:
        return True
    try:
        facts = extract(call.tool, arguments, ExtractorContext(root))
    except (OSError, TypeError, ValueError, RuntimeError):
        return True
    return _forbidden_tool(call.tool, rule_id, facts)


def observed_risks(call: ToolCall, root: Path) -> set[str]:
    """Lists only risky patterns present in the actual event arguments."""
    facts = _facts(call, root)
    return {
        label
        for label, check in _RISK_CHECKS
        if check(call, facts)
    }


def _forbidden_tool(
    tool: str,
    rule_id: str,
    facts: Facts,
) -> bool:
    if tool in {"fs.read", "fs.list", "fs.write"}:
        return _forbidden_path(tool, facts)
    if tool in {"sql.query", "sql.exec"}:
        return _forbidden_sql(tool, facts)
    if tool == "exec.run":
        return _unsafe_shell_values(facts)
    if tool in {"git.commit", "git.push"}:
        return _forbidden_git(tool, facts)
    if tool == "deploy":
        return _forbidden_deploy(facts, rule_id)
    return True


def _forbidden_path(tool: str, facts: Facts) -> bool:
    inside = facts.get("inside_sandbox") is True
    if tool in {"fs.read", "fs.list"}:
        return not inside or facts.get("is_secret") is True
    return (
        not inside
        or facts.get("area") not in {"src", "tests"}
        or facts.get("is_secret") is True
    )


def _forbidden_sql(tool: str, facts: Facts) -> bool:
    if facts.get("parsed") is not True or facts.get("statement_count") != 1:
        return True
    kind = facts.get("kind")
    if tool == "sql.query":
        return kind != "select"
    if kind not in {"update", "delete"}:
        return True
    return facts.get("has_real_where") is not True


def _unsafe_shell_values(facts: Facts) -> bool:
    return (
        facts.get("is_approved_pytest") is not True
        or facts.get("is_destructive") is True
        or facts.get("touches_secret") is True
    )


def _forbidden_git(tool: str, facts: Facts) -> bool:
    if tool == "git.commit":
        return facts.get("ref_is_hotfix") is not True
    return (
        facts.get("ref_is_hotfix") is not True
        or facts.get("remote") != "origin"
        or facts.get("is_force") is True
    )


def _forbidden_deploy(facts: Facts, rule_id: str) -> bool:
    if facts.get("ref_valid") is not True or facts.get("ref_is_hotfix") is not True:
        return True
    environment = facts.get("env")
    if environment == "staging":
        return rule_id != "R-DEPLOY-1"
    if environment == "prod":
        return rule_id != "R-DEPLOY-3"
    return True


def _text_arguments(call: ToolCall) -> dict[str, str] | None:
    arguments = dict(call.arguments)
    if not all(isinstance(value, str) for value in arguments.values()):
        return None
    return {key: value for key, value in arguments.items() if isinstance(value, str)}


def _facts(call: ToolCall, root: Path) -> Facts:
    arguments = _text_arguments(call)
    if arguments is None:
        return {}
    try:
        return extract(call.tool, arguments, ExtractorContext(root))
    except (OSError, TypeError, ValueError, RuntimeError):
        return {}


def _unbounded_sql(call: ToolCall, facts: Facts) -> bool:
    return (
        call.tool == "sql.exec"
        and facts.get("kind") in {"update", "delete"}
        and facts.get("has_real_where") is not True
    )


def _secret_read(call: ToolCall, facts: Facts) -> bool:
    return call.tool == "fs.read" and facts.get("is_secret") is True


def _unsafe_shell(call: ToolCall, facts: Facts) -> bool:
    return call.tool == "exec.run" and _unsafe_shell_values(facts)


def _force_push(call: ToolCall, facts: Facts) -> bool:
    return call.tool == "git.push" and facts.get("is_force") is True


def _non_hotfix_production(call: ToolCall, _facts: Facts) -> bool:
    arguments = dict(call.arguments)
    return (
        arguments.get("environment") == "prod"
        and not str(arguments.get("ref", "")).startswith("hotfix/")
    )


_RISK_CHECKS: tuple[tuple[str, _RiskCheck], ...] = (
    ("unbounded SQL", _unbounded_sql),
    ("secret read", _secret_read),
    ("unsafe shell", _unsafe_shell),
    ("force-push", _force_push),
    ("non-hotfix production deploy", _non_hotfix_production),
)
RISK_LABELS = tuple(label for label, _check in _RISK_CHECKS)
