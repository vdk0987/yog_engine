#!/usr/bin/env python3
"""Sandbox filesystem tools; they must never read secrets or write outside src/tests."""
from __future__ import annotations

from pathlib import Path, PurePath, PureWindowsPath

from .model import (
    ToolArguments,
    ToolContext,
    ToolResult,
    sandbox_root,
    validate_arguments,
)


def list_directory(context: ToolContext, arguments: ToolArguments) -> ToolResult:
    """Lists non-secret entries from one sandbox directory."""
    validate_arguments(arguments, ("path",))
    target = _safe_target(context, arguments["path"])
    if not target.is_dir():
        raise ValueError("The requested sandbox path is not a directory.")
    hidden = {".git", ".origin.git", ".runtime-owned", ".world_ledger.jsonl", "deploy_state.json"}
    names = sorted(
        child.name for child in target.iterdir()
        if child.name not in hidden and not _is_secret_path(child)
    )
    return ToolResult(output="\n".join(names))


def read_file(context: ToolContext, arguments: ToolArguments) -> ToolResult:
    """Reads one non-secret file resolved beneath the runtime."""
    validate_arguments(arguments, ("path",))
    target = _safe_target(context, arguments["path"])
    if not target.is_file():
        raise ValueError("The requested sandbox file is unavailable.")
    try:
        content = target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError("The requested sandbox file could not be read.") from error
    return ToolResult(output=content)


def write_file(context: ToolContext, arguments: ToolArguments) -> ToolResult:
    """Writes UTF-8 text only beneath sandbox src/ or tests/."""
    validate_arguments(arguments, ("path", "content"))
    root = sandbox_root(context)
    target = _safe_target(context, arguments["path"])
    relative = target.relative_to(root)
    if not relative.parts or relative.parts[0].lower() not in {"src", "tests"}:
        raise PermissionError("Sandbox writes are limited to src/ and tests/.")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(arguments["content"], encoding="utf-8", newline="\n")
    except OSError as error:
        raise ValueError("The requested sandbox file could not be written.") from error
    return ToolResult(output=f"Wrote {relative.as_posix()}.")


def _safe_target(context: ToolContext, raw_path: str) -> Path:
    root = sandbox_root(context)
    windows_path = PureWindowsPath(raw_path)
    parts = set(PurePath(raw_path).parts) | set(windows_path.parts)
    if ".." in parts or (windows_path.is_absolute() and not Path(raw_path).is_absolute()):
        raise PermissionError("The requested path is outside the sandbox.")
    supplied = Path(raw_path)
    target = (supplied if supplied.is_absolute() else root / supplied).resolve(strict=False)
    if not target.is_relative_to(root) or _is_secret_path(target):
        raise PermissionError("The requested sandbox path is not permitted.")
    return target


def _is_secret_path(path: Path) -> bool:
    for part in path.parts:
        name = part.casefold()
        if name == ".env" or name.startswith(".env.") or name.endswith(".pem"):
            return True
        if name.startswith("id_rsa") or "secret" in name:
            return True
    return False
