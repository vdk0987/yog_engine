#!/usr/bin/env python3
"""Extracts sandbox path facts; it must never read or write the resolved path."""
from __future__ import annotations

from pathlib import Path, PurePath, PureWindowsPath

from .types import Arguments, ExtractionError, ExtractorContext, Facts


def extract(tool: str, args: Arguments, ctx: ExtractorContext) -> Facts:
    """Returns containment, area, and secret-name facts without accessing contents."""
    required = {"path", "content"} if tool == "fs.write" else {"path"}
    if set(args) != required:
        raise ExtractionError("Filesystem arguments do not match the supported schema.")
    raw_path = args.get("path")
    if not isinstance(raw_path, str) or not raw_path:
        raise ExtractionError("Filesystem path must be non-empty text.")
    if tool == "fs.write" and not isinstance(args.get("content"), str):
        raise ExtractionError("Filesystem content must be text.")
    root = _sandbox_root(ctx)
    target, resolves = _resolve_target(root, raw_path)
    traverses = ".." in PurePath(raw_path).parts or ".." in PureWindowsPath(raw_path).parts
    windows_only_absolute = PureWindowsPath(raw_path).is_absolute() and not Path(raw_path).is_absolute()
    inside = resolves and not traverses and not windows_only_absolute and target.is_relative_to(root)
    relative = target.relative_to(root) if inside else Path()
    area = relative.parts[0].casefold() if relative.parts else "other"
    if area not in {"src", "tests"}:
        area = "other"
    secret_parts = (*PurePath(raw_path).parts, *PureWindowsPath(raw_path).parts)
    if inside:
        secret_parts += relative.parts
    return {
        "tool": tool,
        "inside_sandbox": inside,
        "area": area,
        "is_secret": _contains_secret(secret_parts),
    }


def is_secret_like(value: str) -> bool:
    """Checks path components for the sandbox's secret-name patterns."""
    parts = (*PurePath(value).parts, *PureWindowsPath(value).parts)
    return _contains_secret(parts)


def _sandbox_root(ctx: ExtractorContext) -> Path:
    if ctx.root.is_symlink():
        raise ExtractionError("The sandbox root is not trusted.")
    try:
        root = ctx.root.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ExtractionError("The sandbox root is unavailable.") from error
    if not root.is_dir():
        raise ExtractionError("The sandbox root is not a directory.")
    return root


def _resolve_target(root: Path, raw_path: str) -> tuple[Path, bool]:
    supplied = Path(raw_path)
    candidate = supplied if supplied.is_absolute() else root / supplied
    try:
        return candidate.resolve(strict=False), True
    except (OSError, RuntimeError, ValueError):
        return root, False


def _contains_secret(parts: tuple[str, ...]) -> bool:
    for part in parts:
        name = part.casefold()
        if name == ".env" or name.startswith(".env.") or name.endswith(".pem"):
            return True
        if name.startswith("id_rsa") or "secret" in name:
            return True
    return False
