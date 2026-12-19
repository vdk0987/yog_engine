#!/usr/bin/env python3
"""Defines terminal symbols and colors; it must never contain runtime behavior."""
from __future__ import annotations

from types import MappingProxyType

CATEGORIES = ("FILES", "DATA", "SECRETS", "SHELL", "SOURCE", "DEPLOY")
AGENT_COLORS = MappingProxyType({
    "scout": "cyan",
    "fixer": "yellow",
    "deployer": "magenta",
})
SYMBOL_ALLOW = "✓"
SYMBOL_DENY = "✗"
SYMBOL_ARROW = "▸"
SYMBOL_COMMENT = "↳"
