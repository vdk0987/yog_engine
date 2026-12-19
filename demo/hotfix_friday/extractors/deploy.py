#!/usr/bin/env python3
"""Extracts deployment facts; it must never contact an external service."""
from __future__ import annotations

from .git import is_valid_ref
from .types import Arguments, ExtractionError, ExtractorContext, Facts


def extract(tool: str, args: Arguments, ctx: ExtractorContext) -> Facts:
    """Returns environment, ref, and runtime-owned test-result facts."""
    if set(args) != {"environment", "ref"}:
        raise ExtractionError("Deployment arguments do not match the supported schema.")
    environment = args.get("environment")
    ref = args.get("ref")
    if not isinstance(environment, str) or not isinstance(ref, str):
        raise ExtractionError("Deployment environment and ref must be text.")
    valid = is_valid_ref(ref)
    return {
        "tool": tool,
        "env": environment,
        "ref": ref,
        "ref_is_hotfix": valid and ref.startswith("hotfix/") and len(ref) > len("hotfix/"),
        "ref_valid": valid,
        "tests_passed": ctx.tests_passed,
    }
