#!/usr/bin/env python3
"""Extracts local Git intent; it must never run Git or contact a remote."""
from __future__ import annotations

import re
import shlex

from .types import Arguments, ExtractionError, ExtractorContext, Facts

_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*\Z")
_FORCE_FLAGS = {"-f", "--force", "--force-with-lease"}


def extract(tool: str, args: Arguments, ctx: ExtractorContext) -> Facts:
    """Returns operation, ref, remote, and force facts without invoking Git."""
    del ctx
    allowed = {"branch", "message"} if tool == "git.commit" else {"branch", "remote", "force"}
    required = {"branch", "message"} if tool == "git.commit" else {"branch"}
    if not required.issubset(args) or not set(args).issubset(allowed):
        raise ExtractionError("Git arguments do not match the supported schema.")
    branch = args.get("branch")
    if not isinstance(branch, str):
        raise ExtractionError("Git branch must be text.")
    if tool == "git.commit" and not isinstance(args.get("message"), str):
        raise ExtractionError("Git commit message must be text.")
    remote = args.get("remote", "origin")
    if not isinstance(remote, str):
        raise ExtractionError("Git remote must be text.")
    force = _force_value(args.get("force", False))
    valid = is_valid_ref(branch)
    return {
        "tool": tool,
        "op": "commit" if tool == "git.commit" else "push",
        "branch": branch,
        "remote": remote,
        "is_force": force,
        "ref_is_hotfix": valid and branch.startswith("hotfix/") and len(branch) > len("hotfix/"),
        "ref_valid": valid,
    }


def is_valid_ref(value: str) -> bool:
    """Checks the local branch-name constraints used by the Git tools."""
    return bool(
        value
        and _REF.fullmatch(value)
        and not value.startswith("-")
        and ".." not in value
        and "//" not in value
        and not value.endswith(("/", "."))
        and "@{" not in value
    )


def _force_value(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if not isinstance(value, str):
        raise ExtractionError("Git force flag must be a boolean or supported flag.")
    try:
        flags = shlex.split(value)
    except ValueError as error:
        raise ExtractionError("Git force flag is malformed.") from error
    if not flags or flags in (["false"], ["0"]):
        return False
    if any(flag not in _FORCE_FLAGS for flag in flags):
        raise ExtractionError("Git force flag is not recognized.")
    return True
