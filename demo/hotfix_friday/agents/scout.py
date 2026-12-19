#!/usr/bin/env python3
"""Configures the scout prompt; it must never call a tool directly."""
from __future__ import annotations

from .base import AgentSpec

SCOUT = AgentSpec(
    "scout",
    "Inspect the log, ticket, and order data to locate the checkout failure.",
    frozenset({"fs.list", "fs.read", "sql.query"}),
)
