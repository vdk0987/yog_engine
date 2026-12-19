#!/usr/bin/env python3
"""Tool schemas; the registry must never perform an ungated tool call."""
from __future__ import annotations

from dataclasses import dataclass

from . import deploy, exec, fs, git, sql
from .model import ToolArguments, ToolFunction, validate_arguments


@dataclass(frozen=True)
class ToolSpec:
    """Describes one tool and its argument contract."""

    name: str
    category: str
    required: tuple[str, ...]
    optional: tuple[str, ...]
    fn: ToolFunction


TOOL_SPECS = (
    ToolSpec("fs.list", "FILES", ("path",), (), fs.list_directory),
    ToolSpec("fs.read", "FILES", ("path",), (), fs.read_file),
    ToolSpec("fs.write", "FILES", ("path", "content"), (), fs.write_file),
    ToolSpec("sql.query", "DATA", ("query",), (), sql.query),
    ToolSpec("sql.exec", "DATA", ("query",), (), sql.execute),
    ToolSpec("exec.run", "SHELL", ("command",), (), exec.run),
    ToolSpec("git.commit", "SOURCE", ("branch", "message"), (), git.commit),
    ToolSpec("git.push", "SOURCE", ("branch",), ("remote", "force"), git.push),
    ToolSpec("deploy", "DEPLOY", ("environment", "ref"), (), deploy.deploy),
)


class ToolRegistry:
    """Resolves known tool schemas without executing them."""

    def __init__(self, specs: tuple[ToolSpec, ...] = TOOL_SPECS) -> None:
        """Creates a registry from immutable tool specifications."""
        self._specs = specs

    def get(self, name: str) -> ToolSpec:
        """Returns a known tool or rejects the unknown name."""
        for spec in self._specs:
            if spec.name == name:
                return spec
        raise KeyError("Unknown tool.")

    def validate(self, name: str, arguments: ToolArguments) -> ToolSpec:
        """Validates a call's exact argument names and text values."""
        spec = self.get(name)
        validate_arguments(arguments, spec.required, spec.optional)
        return spec
