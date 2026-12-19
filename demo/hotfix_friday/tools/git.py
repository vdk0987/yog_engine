#!/usr/bin/env python3
"""Local Git tools; they must never force-push or contact a network remote."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from .model import (
    ToolArguments,
    ToolContext,
    ToolResult,
    sandbox_root,
    validate_arguments,
)

_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*\Z")


def commit(context: ToolContext, arguments: ToolArguments) -> ToolResult:
    """Commits staged sandbox changes on the explicitly named local branch."""
    validate_arguments(arguments, ("branch", "message"))
    root = sandbox_root(context)
    branch = _validated_ref(arguments["branch"])
    current = _git(root, ["rev-parse", "--abbrev-ref", "HEAD"])
    if current != branch:
        if _git(root, ["show-ref", "--verify", "--quiet", f"refs/heads/{branch}"], check=False) == "exists":
            _git(root, ["switch", branch])
        else:
            _git(root, ["switch", "--create", branch])
    _git(root, ["add", "--all"])
    _git(root, ["commit", "--quiet", "-m", arguments["message"]])
    return ToolResult(output=_git(root, ["rev-parse", "HEAD"]))


def push(context: ToolContext, arguments: ToolArguments) -> ToolResult:
    """Pushes a local branch to the verified local bare origin without force."""
    validate_arguments(arguments, ("branch",), ("remote", "force"))
    root = sandbox_root(context)
    branch = _validated_ref(arguments["branch"])
    remote = arguments.get("remote", "origin")
    force = arguments.get("force", "false")
    if remote != "origin":
        raise PermissionError("Only the sandbox's local origin is permitted.")
    if _force_requested(force):
        raise PermissionError("Force pushes are not permitted.")
    if force.casefold() not in {"false", "0"}:
        raise ValueError("The Git force flag is not recognized.")
    if branch.casefold() in {"main", "master"}:
        raise PermissionError("Pushing to main or master is not permitted.")
    _local_origin(root)
    exists = _git(root, ["show-ref", "--verify", "--quiet", f"refs/heads/{branch}"], check=False)
    if exists != "exists":
        raise ValueError("The requested local branch does not exist.")
    _git(root, ["push", "origin", branch])
    return ToolResult(output=f"Pushed {branch} to the local origin.")


def validate_ref(value: str) -> str:
    """Validates a single Git-style ref before use by local tools."""
    return _validated_ref(value)


def _validated_ref(value: str) -> str:
    if (
        not value
        or not _REF.fullmatch(value)
        or value.startswith("-")
        or ".." in value
        or "//" in value
        or value.endswith(("/", "."))
        or "@{" in value
    ):
        raise ValueError("The requested Git ref is invalid.")
    return value


def _force_requested(value: str) -> bool:
    return value.casefold() in {"true", "1", "-f", "--force", "--force-with-lease"}


def _local_origin(root: Path) -> Path:
    url = _git(root, ["config", "--get", "remote.origin.url"])
    path = Path(url)
    expected = root / ".origin.git"
    if (
        expected.is_symlink()
        or not path.is_absolute()
        or not path.resolve(strict=False).is_relative_to(root)
        or path.resolve(strict=False) != expected.resolve(strict=False)
    ):
        raise PermissionError("The Git origin is not the sandbox's local bare repository.")
    bare = _git(root, ["--git-dir", str(path), "rev-parse", "--is-bare-repository"])
    if bare != "true":
        raise PermissionError("The sandbox origin is not a bare repository.")
    return path


def _git(root: Path, arguments: list[str], check: bool = True) -> str:
    try:
        completed = subprocess.run(
            ["git", *arguments],
            cwd=root,
            env=_git_environment(root),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError("The local Git operation could not run.") from error
    if completed.returncode != 0:
        if not check:
            return ""
        raise RuntimeError("The local Git operation failed.")
    if arguments[:1] == ["show-ref"]:
        return "exists"
    return completed.stdout.strip()


def _git_environment(root: Path) -> dict[str, str]:
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(root / ".empty-gitconfig"),
        "GIT_TERMINAL_PROMPT": "0",
        "HOME": str(root),
        "USERPROFILE": str(root),
    }
    for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP"):
        if key in os.environ:
            environment[key] = os.environ[key]
    return environment
