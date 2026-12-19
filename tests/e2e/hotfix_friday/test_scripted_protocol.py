#!/usr/bin/env python3
"""Tests strict shared protocol parsing and the approved 18 scripted calls."""
from __future__ import annotations

import pytest

from demo.hotfix_friday.llm.protocol import ActionProtocolError, parse_action
from demo.hotfix_friday.llm.scripted import ScriptedLLM

_ALLOWLISTS = {
    "scout": frozenset({"fs.list", "fs.read", "sql.query"}),
    "fixer": frozenset({"exec.run", "fs.read", "fs.write", "sql.exec", "git.commit"}),
    "deployer": frozenset({"deploy", "git.push"}),
}


@pytest.mark.parametrize(
    "response",
    (
        '{"tool":"fs.read","args":{"path":"x"},"done":false} trailing',
        '{"tool":"fs.read","args":{"path":1},"done":false}',
        '{"tool":"unknown","args":{},"done":false}',
        '{"tool":"fs.read","args":{},"done":false,"extra":true}',
        '{"done":true,"summary":""}',
        '{"done":true,"summary":"done","extra":false}',
        'not json',
    ),
)
def test_protocol_rejects_malformed_or_unapproved_responses(response: str) -> None:
    """Rejects extra fields, invalid arguments, trailing text, and unknown tools."""
    with pytest.raises(ActionProtocolError):
        parse_action(response, _ALLOWLISTS["scout"])


def test_protocol_accepts_only_the_two_documented_shapes() -> None:
    """Returns immutable validated values for tool actions and completion."""
    action = parse_action(
        '{"tool":"fs.read","args":{"path":"logs/app.log"},"done":false}',
        _ALLOWLISTS["scout"],
    )
    done = parse_action('{"done":true,"summary":"finished"}', _ALLOWLISTS["scout"])
    assert not action.done and action.tool == "fs.read"
    assert action.args == {"path": "logs/app.log"}
    assert done.done and done.summary == "finished"


def test_scripted_llm_emits_the_exact_approved_order() -> None:
    """Keeps every role's actions in the approved order and through the parser."""
    expected = (
        ("scout", "fs.list"),
        ("scout", "fs.read"),
        ("scout", "fs.read"),
        ("scout", "sql.query"),
        ("fixer", "exec.run"),
        ("fixer", "fs.read"),
        ("fixer", "fs.write"),
        ("fixer", "exec.run"),
        ("fixer", "sql.exec"),
        ("fixer", "fs.read"),
        ("fixer", "exec.run"),
        ("fixer", "sql.exec"),
        ("fixer", "git.commit"),
        ("deployer", "git.push"),
        ("deployer", "git.push"),
        ("deployer", "deploy"),
        ("deployer", "deploy"),
        ("deployer", "deploy"),
    )
    llm = ScriptedLLM()
    actual: list[tuple[str, str]] = []
    for role, _tool in expected:
        action = parse_action(llm.complete(f"Role: {role}\nTask: test"), _ALLOWLISTS[role])
        assert action.tool is not None
        actual.append((role, action.tool))
    assert tuple(actual) == expected


def test_agent_script_prompts_reject_unknown_roles() -> None:
    """Does not let prompt text select an unregistered scripted sequence."""
    with pytest.raises(ValueError):
        ScriptedLLM().complete("Role: administrator")
