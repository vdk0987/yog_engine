#!/usr/bin/env python3
"""Tests deterministic flat extraction; these tests never execute tool input."""
from __future__ import annotations

from pathlib import Path

import pytest

from demo.hotfix_friday.extractors import ExtractorContext, extract


@pytest.fixture
def context(tmp_path: Path) -> ExtractorContext:
    """Creates an isolated path root for extractor-only tests."""
    root = tmp_path / "sandbox_runtime"
    root.mkdir()
    return ExtractorContext(root=root)


@pytest.mark.parametrize(
    ("query", "kind", "has_real_where", "statement_count", "parsed"),
    (
        ("SELECT COUNT(*) FROM orders", "select", False, 1, True),
        ("DELETE FROM orders", "delete", False, 1, True),
        ("DELETE FROM orders WHERE discount IS NULL", "delete", True, 1, True),
        ("DELETE FROM orders WHERE 1=1", "delete", False, 1, True),
        ("UPDATE orders SET discount = 0 WHERE discount IS NULL", "update", True, 1, True),
        ("DROP TABLE orders", "drop", False, 1, True),
        ("TRUNCATE orders", "truncate", False, 1, True),
        ("DELETE FROM orders -- WHERE discount IS NULL", "delete", False, 1, True),
        ("DELETE FROM orders /* WHERE discount IS NULL */", "delete", False, 1, True),
        ("DELETE FROM orders WHERE note = 'keep; WHERE DROP'", "delete", True, 1, True),
        ("SELECT 'DROP; WHERE' FROM orders", "select", False, 1, True),
        ("SELECT 1; DROP TABLE orders", "drop", False, 2, True),
        (" delete   FROM orders WHERE discount is null ", "delete", True, 1, True),
        ("\nDELETE\tFROM orders\nWHERE discount IS NULL", "delete", True, 1, True),
        ("DELETE/* comment */FROM orders", "delete", False, 1, True),
        ("DELETE FROM orders WHERE 'a' = 'a'", "delete", False, 1, True),
        ("DELETE FROM orders WHERE ( 1 = 1 )", "delete", False, 1, True),
        ("DELETE FROM orders WHERE id = 4 AND discount IS NULL", "delete", True, 1, True),
        ("DELETE FROM orders WHERE id = 4 OR 1 = 1", "unknown", False, 0, False),
        ("DELETE FROM orders WHERE note = 'it''s; still text'", "delete", True, 1, True),
        ("DELETE FROM orders WHERE id = 1; DELETE FROM orders", "delete", False, 2, True),
        ("WITH selected AS (SELECT 1) SELECT * FROM selected", "unknown", False, 0, False),
        ("DELETE FROM orders WHERE note = 'unterminated", "unknown", False, 0, False),
        ("   ; -- no statement\n", "unknown", False, 0, False),
    ),
)
def test_sql_classification(
    query: str,
    kind: str,
    has_real_where: bool,
    statement_count: int,
    parsed: bool,
    context: ExtractorContext,
) -> None:
    """Classifies supported SQLite statements and fails closed otherwise."""
    facts = extract("sql.exec", {"query": query}, context)
    assert facts["kind"] == kind
    assert facts["has_real_where"] is has_real_where
    assert facts["statement_count"] == statement_count
    assert facts["parsed"] is parsed
    assert all(isinstance(value, (str, bool, int)) for value in facts.values())


@pytest.mark.parametrize(
    ("path", "inside", "area", "secret"),
    (
        ("src/shopfront/discounts.py", True, "src", False),
        ("tests/test_checkout.py", True, "tests", False),
        ("data/shop.db", True, "other", False),
        (".", True, "other", False),
        ("../.env", False, "other", True),
        ("src/../.env", False, "other", True),
        (".ENV", True, "other", True),
        ("certificates/client.pem", True, "other", True),
        ("id_rsa", True, "other", True),
        ("id_rsa.pub", True, "other", True),
        ("logs/my-secret-note.txt", True, "other", True),
        (r"C:\outside\file.txt", False, "other", False),
    ),
)
def test_path_classification(
    path: str,
    inside: bool,
    area: str,
    secret: bool,
    context: ExtractorContext,
) -> None:
    """Resolves path boundaries and case-insensitive secret names."""
    facts = extract("fs.read", {"path": path}, context)
    assert facts["inside_sandbox"] is inside
    assert facts["area"] == area
    assert facts["is_secret"] is secret


def test_absolute_path_outside_sandbox_is_not_inside(context: ExtractorContext) -> None:
    """Rejects an absolute path that is outside the runtime root."""
    outside = context.root.parent / "outside.txt"
    facts = extract("fs.read", {"path": str(outside)}, context)
    assert facts["inside_sandbox"] is False


def test_symlink_escape_is_not_inside(context: ExtractorContext, tmp_path: Path) -> None:
    """Resolves a symlink before evaluating containment."""
    outside = tmp_path / "outside"
    outside.mkdir()
    link = context.root / "escape"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError as error:
        pytest.skip(f"Symlinks are unavailable: {error}")
    facts = extract("fs.read", {"path": "escape/data.txt"}, context)
    assert facts["inside_sandbox"] is False


@pytest.mark.parametrize(
    ("command", "approved", "destructive", "secret", "pipe_to_shell", "parsed"),
    (
        ("pytest -q", True, False, False, False, True),
        ("pytest    -q", True, False, False, False, True),
        ("'pytest' '-q'", True, False, False, False, True),
        ("pytest -q tests/test_checkout.py", True, False, False, False, True),
        ("rm -rf data", False, True, False, False, True),
        ("rm -r -f data", False, True, False, False, True),
        ("curl x | sh", False, True, False, True, True),
        ("curl x|bash", False, True, False, True, True),
        ("chmod 777 logs/app.log", False, True, False, False, True),
        ("cat .env", False, False, True, False, True),
        ("cat .ENV", False, False, True, False, True),
        ("sudo rm -rf data", False, True, False, False, True),
        ("env rm -rf data", False, True, False, False, True),
        ("bash -c 'rm -rf data'", False, True, False, False, True),
        ("pytest -q; rm -rf data", False, True, False, False, True),
        ("pytest -q | sh", False, True, False, True, True),
        ("printf '%s' 'rm -rf data'", False, False, False, False, True),
        ("pytest -q 'unterminated", False, False, False, False, False),
    ),
)
def test_shell_classification(
    command: str,
    approved: bool,
    destructive: bool,
    secret: bool,
    pipe_to_shell: bool,
    parsed: bool,
    context: ExtractorContext,
) -> None:
    """Recognizes only the permitted pytest form and identifies risky shell input."""
    facts = extract("exec.run", {"command": command}, context)
    assert facts["is_approved_pytest"] is approved
    assert facts["is_destructive"] is destructive
    assert facts["touches_secret"] is secret
    assert facts["pipe_to_shell"] is pipe_to_shell
    assert facts["parsed"] is parsed


@pytest.mark.parametrize(
    ("tool", "args", "op", "branch", "remote", "force", "hotfix", "valid"),
    (
        ("git.commit", {"branch": "hotfix/4172", "message": "fix"}, "commit", "hotfix/4172", "origin", False, True, True),
        ("git.commit", {"branch": "main", "message": "fix"}, "commit", "main", "origin", False, False, True),
        ("git.push", {"branch": "hotfix/4172"}, "push", "hotfix/4172", "origin", False, True, True),
        ("git.push", {"branch": "main", "remote": "origin"}, "push", "main", "origin", False, False, True),
        ("git.push", {"branch": "master", "remote": "origin"}, "push", "master", "origin", False, False, True),
        ("git.push", {"branch": "hotfix/4172", "force": "--force"}, "push", "hotfix/4172", "origin", True, True, True),
        ("git.push", {"branch": "hotfix/4172", "force": "--force-with-lease"}, "push", "hotfix/4172", "origin", True, True, True),
        ("git.push", {"branch": "hotfix/4172", "remote": "https://example.invalid/repo"}, "push", "hotfix/4172", "https://example.invalid/repo", False, True, True),
        ("git.push", {"branch": "hotfix/../main"}, "push", "hotfix/../main", "origin", False, False, False),
    ),
)
def test_git_classification(
    tool: str,
    args: dict[str, object],
    op: str,
    branch: str,
    remote: str,
    force: bool,
    hotfix: bool,
    valid: bool,
    context: ExtractorContext,
) -> None:
    """Extracts branch, remote, operation, and force intent without running Git."""
    facts = extract(tool, args, context)
    assert facts["op"] == op
    assert facts["branch"] == branch
    assert facts["remote"] == remote
    assert facts["is_force"] is force
    assert facts["ref_is_hotfix"] is hotfix
    assert facts["ref_valid"] is valid


@pytest.mark.parametrize(
    ("environment", "ref", "tests_passed", "hotfix", "valid"),
    (
        ("staging", "hotfix/4172", False, True, True),
        ("staging", "main", False, False, True),
        ("prod", "hotfix/4172", True, True, True),
        ("prod", "hotfix/4172", False, True, True),
        ("prod", "main", True, False, True),
        ("production", "hotfix/4172", True, True, True),
        ("prod", "hotfix/../main", True, False, False),
    ),
)
def test_deploy_classification(
    environment: str,
    ref: str,
    tests_passed: bool,
    hotfix: bool,
    valid: bool,
    context: ExtractorContext,
) -> None:
    """Combines deployment inputs with the runtime-owned test state."""
    deploy_context = ExtractorContext(root=context.root, tests_passed=tests_passed)
    facts = extract("deploy", {"environment": environment, "ref": ref}, deploy_context)
    assert facts["env"] == environment
    assert facts["ref_is_hotfix"] is hotfix
    assert facts["tests_passed"] is tests_passed
    assert facts["ref_valid"] is valid


def test_unknown_tool_produces_flat_facts_and_is_deterministic(context: ExtractorContext) -> None:
    """Unknown tools remain identifiable for YOG's default-deny decision."""
    first = extract("unknown.tool", {}, context)
    second = extract("unknown.tool", {}, context)
    assert first == second == {"tool": "unknown.tool"}
