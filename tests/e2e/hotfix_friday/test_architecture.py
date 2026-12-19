#!/usr/bin/env python3
"""Enforces the planned dependency direction between demo layers."""
from __future__ import annotations

import ast
from pathlib import Path

_PACKAGE = Path(__file__).parents[3] / "demo" / "hotfix_friday"


def test_low_level_layers_do_not_import_policy_or_ui() -> None:
    """Keeps extractors, tools, and world below the gate and presentation layers."""
    for path in _python_files():
        relative = path.relative_to(_PACKAGE)
        if relative.parts[0] in {"extractors", "tools"} or path.name == "world.py":
            imports = _project_imports(path)
            assert not imports.intersection({"gate", "agents", "ui", "runtime"})


def test_agents_and_ui_follow_their_allowed_dependencies() -> None:
    """Prevents agents from reaching tools and UI from reaching runtime internals."""
    for path in _python_files():
        relative = path.relative_to(_PACKAGE)
        if relative.parts[0] == "agents":
            assert _project_imports(path).issubset({"base", "runtime", "llm"})
        if relative.parts[0] == "ui":
            assert _project_imports(path).issubset(
                {"events", "layout", "live", "state", "theme"},
            )


def _python_files() -> tuple[Path, ...]:
    return tuple(path for path in _PACKAGE.rglob("*.py") if "__pycache__" not in path.parts)


def _project_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.module and node.module.startswith("demo.hotfix_friday."):
                roots.add(node.module.removeprefix("demo.hotfix_friday.").split(".", 1)[0])
            elif node.level:
                root = (node.module or "").split(".", 1)[0]
                if root:
                    roots.add(root)
                elif node.level > 0:
                    roots.update(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.Import):
            roots.update(
                alias.name.removeprefix("demo.hotfix_friday.").split(".", 1)[0]
                for alias in node.names
                if alias.name.startswith("demo.hotfix_friday.")
            )
    return roots
