#!/usr/bin/env python3
"""Shared tool types; they must never contain policy or agent behavior."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ToolContext:
    """Carries the single permitted sandbox root."""

    root: Path


@dataclass(frozen=True)
class ToolResult:
    """Returns sanitized tool output and execution metadata."""

    output: str
    returncode: int = 0
    executed: bool = True


ToolArguments = Mapping[str, str]
ToolFunction = Callable[[ToolContext, ToolArguments], ToolResult]


def sandbox_root(context: ToolContext) -> Path:
    """Validates and returns the fixed generated sandbox directory."""
    expected = Path(__file__).resolve().parents[1] / "sandbox_runtime"
    root = context.root.resolve(strict=True)
    if expected.is_symlink() or root != expected.resolve(strict=False):
        raise PermissionError("The tool context is outside the sandbox.")
    if not (root / ".runtime-owned").is_file():
        raise PermissionError("The sandbox runtime is not initialized.")
    return root


def validate_arguments(
    arguments: ToolArguments,
    required: tuple[str, ...],
    optional: tuple[str, ...] = (),
) -> None:
    """Rejects missing, unknown or non-text tool arguments."""
    keys = set(arguments)
    allowed = set(required) | set(optional)
    if not set(required).issubset(keys) or not keys.issubset(allowed):
        raise ValueError("Tool arguments do not match the registered schema.")
    if any(not isinstance(value, str) for value in arguments.values()):
        raise ValueError("Tool arguments must be text.")
