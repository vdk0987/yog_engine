#!/usr/bin/env python3
"""Extracts shell intent; it must never execute commands or interpolate arguments."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePath, PureWindowsPath

from .path import is_secret_like
from .types import Arguments, ExtractionError, ExtractorContext, Facts


@dataclass(frozen=True)
class ShellToken:
    """Distinguishes shell operators from quoted or escaped word content."""

    value: str
    operator: bool = False


_OPERATORS = ("&&", "||", "|&", ">>", "<<", ";", "|", "&", ">", "<")
_SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish"}
_MAX_COMMAND_LENGTH = 100_000


def extract(tool: str, args: Arguments, ctx: ExtractorContext) -> Facts:
    """Returns safe command, secret-touch, and destructive-pattern facts."""
    del ctx
    command = args.get("command")
    if set(args) != {"command"} or not isinstance(command, str):
        raise ExtractionError("Shell arguments do not match the supported schema.")
    if not command.strip() or len(command) > _MAX_COMMAND_LENGTH:
        return _failure_facts(tool, command)
    try:
        tokens, has_subshell = _tokenize(command)
    except ValueError:
        return _failure_facts(tool, command)
    commands, separators = _segments(tokens)
    binary = _program(commands[0][0]) if commands and commands[0] else ""
    pipe_to_shell = _pipe_to_shell(commands, separators)
    destructive = pipe_to_shell or has_subshell or any(_dangerous(item) for item in commands)
    return {
        "tool": tool,
        "binary": binary,
        "parsed": True,
        "is_approved_pytest": _approved_pytest(commands, separators),
        "is_destructive": destructive,
        "touches_secret": any(is_secret_like(word) for item in commands for word in item),
        "pipe_to_shell": pipe_to_shell,
    }


def _failure_facts(tool: str, command: str) -> Facts:
    return {
        "tool": tool,
        "binary": "",
        "parsed": False,
        "is_approved_pytest": False,
        "is_destructive": False,
        "touches_secret": is_secret_like(command),
        "pipe_to_shell": False,
    }


def _tokenize(command: str) -> tuple[tuple[ShellToken, ...], bool]:
    tokens: list[ShellToken] = []
    word: list[str] = []
    has_subshell = False
    index = 0
    while index < len(command):
        char = command[index]
        if char.isspace():
            _flush_word(tokens, word)
            index += 1
        elif char == "\\":
            if index + 1 >= len(command):
                raise ValueError("trailing escape")
            word.append(command[index + 1])
            index += 2
        elif char in "'\"":
            index, quoted, has_subshell = _read_quote(command, index, char, has_subshell)
            word.extend(quoted)
        elif command.startswith("$(", index) or char == "`":
            index, substitution = _read_substitution(command, index)
            word.append(substitution)
            has_subshell = True
        else:
            operator = next((item for item in _OPERATORS if command.startswith(item, index)), None)
            if operator is None:
                word.append(char)
                index += 1
            else:
                _flush_word(tokens, word)
                tokens.append(ShellToken(operator, True))
                index += len(operator)
    _flush_word(tokens, word)
    return tuple(tokens), has_subshell


def _read_quote(
    command: str,
    index: int,
    quote: str,
    has_subshell: bool,
) -> tuple[int, str, bool]:
    cursor = index + 1
    value: list[str] = []
    while cursor < len(command):
        char = command[cursor]
        if char == quote:
            return cursor + 1, "".join(value), has_subshell
        if quote == '"' and (command.startswith("$(", cursor) or char == "`"):
            has_subshell = True
        if quote == '"' and char == "\\" and cursor + 1 < len(command):
            cursor += 1
            char = command[cursor]
        value.append(char)
        cursor += 1
    raise ValueError("unterminated quote")


def _read_substitution(command: str, index: int) -> tuple[int, str]:
    if command[index] == "`":
        end = command.find("`", index + 1)
        if end < 0:
            raise ValueError("unterminated substitution")
        return end + 1, command[index + 1:end]
    depth = 1
    cursor = index + 2
    while cursor < len(command) and depth:
        depth += (command[cursor] == "(") - (command[cursor] == ")")
        cursor += 1
    if depth:
        raise ValueError("unterminated substitution")
    return cursor, command[index + 2:cursor - 1]


def _flush_word(tokens: list[ShellToken], word: list[str]) -> None:
    if word:
        tokens.append(ShellToken("".join(word)))
        word.clear()


def _segments(
    tokens: tuple[ShellToken, ...],
) -> tuple[tuple[tuple[str, ...], ...], tuple[str, ...]]:
    commands: list[tuple[str, ...]] = []
    separators: list[str] = []
    current: list[str] = []
    for token in tokens:
        if token.operator:
            commands.append(tuple(current))
            current.clear()
            separators.append(token.value)
        else:
            current.append(token.value)
    commands.append(tuple(current))
    return tuple(commands), tuple(separators)


def _approved_pytest(commands: tuple[tuple[str, ...], ...], separators: tuple[str, ...]) -> bool:
    if separators or len(commands) != 1 or not commands[0] or commands[0][0] != "pytest":
        return False
    seen_quiet = False
    for argument in commands[0][1:]:
        if argument == "-q" and not seen_quiet:
            seen_quiet = True
        elif not _test_target(argument):
            return False
    return True


def _test_target(argument: str) -> bool:
    path = PurePath(argument)
    windows = PureWindowsPath(argument)
    return (
        argument == "tests" or argument.startswith("tests/")
    ) and not path.is_absolute() and not windows.is_absolute() and ".." not in path.parts


def _pipe_to_shell(
    commands: tuple[tuple[str, ...], ...],
    separators: tuple[str, ...],
) -> bool:
    for index, separator in enumerate(separators):
        if separator not in {"|", "|&"} or index + 1 >= len(commands):
            continue
        left, right = commands[index], commands[index + 1]
        if left and right and _program(right[0]) in _SHELLS:
            return True
    return False


def _dangerous(command: tuple[str, ...], depth: int = 0) -> bool:
    if not command:
        return False
    core = _core_command(command)
    if not core:
        return False
    name = _program(core[0])
    if name == "rm" and _has_recursive_force(core[1:]):
        return True
    if name == "chmod" and "777" in core[1:]:
        return True
    if depth < 2 and name in _SHELLS and "-c" in core:
        script = core[core.index("-c") + 1:]
        try:
            nested, _ = _tokenize(" ".join(script))
        except ValueError:
            return True
        nested_commands, _ = _segments(nested)
        return any(_dangerous(item, depth + 1) for item in nested_commands)
    return False


def _core_command(command: tuple[str, ...]) -> tuple[str, ...]:
    wrappers = {"sudo", "doas", "env", "nohup", "time", "nice", "timeout", "command", "exec"}
    index = 0
    while index < len(command):
        name = _program(command[index])
        if name in wrappers:
            index += 1
            continue
        if "=" in command[index] and not command[index].startswith("-"):
            index += 1
            continue
        break
    return command[index:]


def _has_recursive_force(arguments: tuple[str, ...]) -> bool:
    flags = "".join(item.lstrip("-") for item in arguments if item.startswith("-") and item != "--")
    return "r" in flags.casefold() and "f" in flags.casefold()


def _program(value: str) -> str:
    path = PureWindowsPath(value) if "\\" in value else PurePath(value)
    return path.name.casefold()
