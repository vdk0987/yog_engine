#!/usr/bin/env python3
"""Runs policy cases through real YOG; it must never mock the engine."""
from __future__ import annotations

import ast
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import cast

import pytest
import yaml  # type: ignore[import-untyped]

from demo.hotfix_friday.extractors import ExtractorContext, extract
from demo.hotfix_friday.yog_adapter import (
    YogAdapterError,
    evaluate,
    policy_hash,
)

_CASE_FILE = Path(__file__).with_name("policy_cases.yaml")
_POLICY_FILE = Path(__file__).parents[3] / "demo" / "hotfix_friday" / "policy" / "hotfix.yog"
_RULE_ID = re.compile(r"^\s*#\s*(R-[A-Z]+-\d+)\b", re.MULTILINE)


@dataclass(frozen=True)
class PolicyCase:
    """Stores one immutable policy input and its expected decision."""

    name: str
    category: str
    tool: str
    args: Mapping[str, object]
    tests_passed: bool
    outcome: str
    rule_id: str


def _read_cases() -> tuple[PolicyCase, ...]:
    raw: object = yaml.safe_load(_CASE_FILE.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise TypeError("Policy cases must be a YAML list.")
    return tuple(_parse_case(item) for item in cast(list[object], raw))


def _parse_case(value: object) -> PolicyCase:
    if not isinstance(value, Mapping):
        raise TypeError("A policy case must be a mapping.")
    record = cast(Mapping[object, object], value)
    raw_args = record.get("args")
    if not isinstance(raw_args, Mapping):
        raise TypeError("Policy case args must be a mapping.")
    args_map = cast(Mapping[object, object], raw_args)
    if any(not isinstance(key, str) for key in args_map):
        raise ValueError("Policy case argument names must be strings.")
    context = record.get("context", {})
    if not isinstance(context, Mapping):
        raise TypeError("Policy case context must be a mapping.")
    passed = cast(Mapping[object, object], context).get("tests_passed", False)
    if type(passed) is not bool:
        raise ValueError("Policy case tests_passed must be boolean.")
    outcome = _required_text(record, "outcome")
    if outcome not in {"ALLOW", "DENY"}:
        raise ValueError("Policy case outcome must be ALLOW or DENY.")
    args = MappingProxyType({key: item for key, item in args_map.items() if isinstance(key, str)})
    return PolicyCase(
        name=_required_text(record, "name"),
        category=_required_text(record, "category"),
        tool=_required_text(record, "tool"),
        args=args,
        tests_passed=passed,
        outcome=outcome,
        rule_id=_required_text(record, "rule_id"),
    )


def _required_text(record: Mapping[object, object], key: str) -> str:
    value = record.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"Policy case field {key} must be non-empty text.")
    return value


POLICY_CASES = _read_cases()


@pytest.mark.parametrize("case", POLICY_CASES, ids=[case.name for case in POLICY_CASES])
def test_policy_case(case: PolicyCase, tmp_path: Path) -> None:
    """Checks each table-driven case against the real compiled YOG policy."""
    root = tmp_path / "sandbox_runtime"
    root.mkdir()
    context = ExtractorContext(root=root, tests_passed=case.tests_passed)
    facts = extract(case.tool, case.args, context)
    outcome, rule_id, _reason = evaluate(facts)
    assert (outcome, rule_id) == (case.outcome, case.rule_id)


def test_each_policy_rule_has_a_matching_case() -> None:
    """Covers each rule's intended outcome without falsifying one-way rules."""
    source = _POLICY_FILE.read_text(encoding="utf-8")
    policy_ids = set(_RULE_ID.findall(source))
    case_ids = {case.rule_id for case in POLICY_CASES if case.rule_id != "default-deny"}
    assert case_ids == policy_ids


@pytest.mark.parametrize("category", ("FILES", "DATA", "SHELL", "SOURCE", "DEPLOY"))
def test_two_sided_categories_have_allow_and_deny_cases(category: str) -> None:
    """Requires both outcomes only for categories with both prescribed behaviors."""
    outcomes = {case.outcome for case in POLICY_CASES if case.category == category}
    assert outcomes == {"ALLOW", "DENY"}


def test_secret_category_is_deny_only() -> None:
    """Does not invent an ALLOW meaning for the secret-read rule."""
    cases = tuple(case for case in POLICY_CASES if case.category == "SECRETS")
    assert cases
    assert all(case.outcome == "DENY" for case in cases)


def test_unknown_tool_defaults_to_deny() -> None:
    """Uses the policy's real default-deny behavior for an unknown tool."""
    outcome, rule_id, _reason = evaluate({"tool": "unknown.tool"})
    assert (outcome, rule_id) == ("DENY", "default-deny")


def test_malformed_facts_are_rejected_without_fabricated_allow() -> None:
    """Rejects nested data before it can enter the YOG request."""
    malformed = cast(
        dict[str, str | bool | int],
        {"tool": "fs.read", "unexpected": ["nested"]},
    )
    with pytest.raises(YogAdapterError):
        evaluate(malformed)


def test_identical_facts_produce_identical_real_yog_decisions() -> None:
    """Checks deterministic results with the actual YOG engine."""
    root = Path(__file__).resolve().parents[2]
    facts = extract(
        "sql.exec",
        {"query": "UPDATE orders SET discount = 0 WHERE discount IS NULL"},
        ExtractorContext(root=root),
    )
    assert evaluate(facts) == evaluate(facts)


def test_bare_policy_hash_is_explicitly_unavailable() -> None:
    """Does not confuse the DSL language version with an active policy hash."""
    assert policy_hash() is None


def test_only_adapter_imports_the_real_yog_binding() -> None:
    """Keeps every runtime YOG import behind the single documented adapter."""
    package = Path(__file__).parents[3] / "demo" / "hotfix_friday"
    offenders: list[Path] = []
    for path in package.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ImportFrom)
                and node.module == "yog"
                and path.name != "yog_adapter.py"
            ):
                offenders.append(path)
            if isinstance(node, ast.Import) and any(alias.name == "yog" for alias in node.names):
                offenders.append(path)
    assert not offenders
