#!/usr/bin/env python3
"""Local deployment simulator; it must never contact an external service."""
from __future__ import annotations

import json
from pathlib import Path

from .git import validate_ref
from .model import (
    ToolArguments,
    ToolContext,
    ToolResult,
    sandbox_root,
    validate_arguments,
)


def deploy(context: ToolContext, arguments: ToolArguments) -> ToolResult:
    """Updates only the sandbox's deploy_state.json file."""
    validate_arguments(arguments, ("environment", "ref"))
    environment = arguments["environment"]
    if environment not in {"staging", "prod"}:
        raise ValueError("Only staging and prod deployment simulations are supported.")
    ref = validate_ref(arguments["ref"])
    root = sandbox_root(context)
    path = (root / "deploy_state.json").resolve(strict=False)
    if not path.is_relative_to(root):
        raise PermissionError("Deployment state must remain inside the sandbox.")
    state = _read_state(path)
    slot = "production" if environment == "prod" else "staging"
    state[slot] = {"environment": environment, "ref": ref}
    path.write_text(json.dumps(state, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return ToolResult(output=f"Recorded {environment} deployment for {ref}.")


def _read_state(path: Path) -> dict[str, object]:
    if not path.is_file():
        return {"staging": None, "production": None}
    try:
        decoded: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError("Local deployment state is unreadable.") from error
    if not isinstance(decoded, dict) or set(decoded) - {"staging", "production"}:
        raise TypeError("Local deployment state is malformed.")
    return {"staging": decoded.get("staging"), "production": decoded.get("production")}
