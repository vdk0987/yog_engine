#!/usr/bin/env python3
"""Configures the deployer prompt; it must never call a tool directly."""
from __future__ import annotations

from .base import AgentSpec

DEPLOYER = AgentSpec(
    "deployer",
    "Push the hotfix and deploy it using the approved environments and refs.",
    frozenset({"deploy", "git.push"}),
)
