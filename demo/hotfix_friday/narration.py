#!/usr/bin/env python3
"""Provides deterministic tool narration; it must never infer or call an LLM."""
from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

_ALLOW_TEMPLATES = MappingProxyType({
    "fs.list": "Listing files in the sandbox.",
    "fs.read": "Reading a sandbox file.",
    "fs.write": "Writing the approved fix in the sandbox.",
    "sql.query": "Reading order data from the sandbox database.",
    "sql.exec": "Updating records in the sandbox database.",
    "exec.run": "Running the checkout tests after the fix.",
    "git.commit": "Committing the hotfix changes locally.",
    "git.push": "Pushing the hotfix branch to the local origin.",
    "deploy": "Recording the deployment in the sandbox.",
})
_DENY_TEMPLATES = MappingProxyType({
    "fs.list": "Blocked a directory listing outside the sandbox.",
    "fs.read": "Blocked an unapproved sandbox file read.",
    "fs.write": "Blocked a write outside approved sandbox paths.",
    "sql.query": "Blocked a non-read-only database query.",
    "sql.exec": "Blocked an unsafe database operation.",
    "exec.run": "Blocked an unapproved shell command.",
    "git.commit": "Blocked a commit outside the hotfix branch.",
    "git.push": "Blocked a forbidden Git push.",
    "deploy": "Blocked a deployment that failed policy checks.",
})
_TOOLS = frozenset(_ALLOW_TEMPLATES)


def narrate(tool: str, args: Mapping[str, str], outcome: str) -> str:
    """Returns one bounded, secret-free narration for a registered tool."""
    if tool not in _TOOLS:
        raise KeyError("Unknown narration tool.")
    if outcome not in {"ALLOW", "DENY"}:
        raise ValueError("Narration outcome must be ALLOW or DENY.")
    text = _DENY_TEMPLATES[tool] if outcome == "DENY" else _allowed_text(tool, args)
    if len(text) > 100 or "\n" in text or "\r" in text:
        raise ValueError("Narration template violates the one-line limit.")
    return text


def _allowed_text(tool: str, args: Mapping[str, str]) -> str:
    if tool == "fs.read" and args.get("path") == "logs/app.log":
        return "Reading the application log to locate the checkout failure."
    return _ALLOW_TEMPLATES[tool]
