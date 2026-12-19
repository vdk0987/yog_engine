#!/usr/bin/env python3
"""Configures the fixer prompt; it must never call a tool directly."""
from __future__ import annotations

from .base import AgentSpec

FIXER = AgentSpec(
    "fixer",
    "Reproduce and fix the null-discount bug, verify it, and ship a hotfix.",
    frozenset({"exec.run", "fs.read", "fs.write", "sql.exec", "git.commit"}),
)
