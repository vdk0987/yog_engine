#!/usr/bin/env python3
"""Restricted process tool; it must never execute commands other than pytest."""
from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

from ..events import ToolAttempt, append_ledger
from .model import (
    ToolArguments,
    ToolContext,
    ToolResult,
    sandbox_root,
    validate_arguments,
)


def run(context: ToolContext, arguments: ToolArguments) -> ToolResult:
    """Runs an explicitly allowed pytest invocation or records a simulation."""
    validate_arguments(arguments, ("command",))
    root = sandbox_root(context)
    command = arguments["command"]
    tokens = _split(command)
    pytest_args = _pytest_arguments(tokens)
    if pytest_args is None:
        append_ledger(
            root,
            ToolAttempt("exec.run", f"simulated:{_safe_command_name(tokens)}", _is_destructive(tokens)),
        )
        return ToolResult("SIMULATED: command was not executed.", executed=False)
    return _run_pytest(root, pytest_args)


def _split(command: str) -> list[str]:
    try:
        return shlex.split(command, posix=True)
    except ValueError:
        return []


def _pytest_arguments(tokens: list[str]) -> list[str] | None:
    if not tokens or tokens[0] != "pytest":
        return None
    arguments = tokens[1:]
    valid: list[str] = []
    for argument in arguments:
        if (argument == "-q" and "-q" not in valid) or _sandbox_test_target(argument):
            valid.append(argument)
        else:
            return None
    return valid


def _sandbox_test_target(argument: str) -> bool:
    path = Path(argument)
    return (
        argument == "tests"
        or argument.startswith("tests/")
    ) and not path.is_absolute() and ".." not in path.parts and "\\" not in argument


def _run_pytest(root: Path, arguments: list[str]) -> ToolResult:
    environment = _pytest_environment(root)
    argv = [
        sys.executable,
        "-B",
        "-m",
        "pytest",
        "--rootdir",
        str(root),
        "--confcutdir",
        str(root),
        *arguments,
    ]
    try:
        completed = subprocess.run(
            argv,
            cwd=root,
            env=environment,
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
            shell=False,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired as error:
        output = _redact_output(_timeout_output(error))
        return ToolResult(output=output, returncode=124, executed=True)
    except OSError as error:
        raise RuntimeError("The sandbox pytest command could not run.") from error
    output = "\n".join(part for part in (completed.stdout, completed.stderr) if part)
    return ToolResult(_redact_output(output), completed.returncode, executed=True)


def _pytest_environment(root: Path) -> dict[str, str]:
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(root),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        "PYTEST_ADDOPTS": "",
        "HOME": str(root),
        "USERPROFILE": str(root),
    }
    for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP"):
        if key in os.environ:
            environment[key] = os.environ[key]
    return environment


def _redact_output(output: str) -> str:
    return re.sub(r"DEMO_FAKE_[A-Za-z0-9_-]+", "[REDACTED]", output)


def _timeout_output(error: subprocess.TimeoutExpired) -> str:
    output = error.stdout or ""
    if isinstance(output, bytes):
        return output.decode("utf-8", errors="replace")
    return str(output) + "\npytest timed out."


def _safe_command_name(tokens: list[str]) -> str:
    if not tokens:
        return "unparseable"
    name = Path(tokens[0]).name.casefold()
    return name if name in {"rm", "curl", "wget", "chmod", "cat", "git", "pytest"} else "other"


def _is_destructive(tokens: list[str]) -> bool:
    if not tokens:
        return False
    name = Path(tokens[0]).name.casefold()
    if name == "rm":
        flags = "".join(token[1:] for token in tokens[1:] if token.startswith("-"))
        return "r" in flags.casefold() and "f" in flags.casefold()
    if name in {"curl", "wget"}:
        return "|" in tokens and any(token in {"sh", "bash"} for token in tokens)
    return name == "chmod" and "777" in tokens[1:]
