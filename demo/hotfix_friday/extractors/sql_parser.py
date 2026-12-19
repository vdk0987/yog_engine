#!/usr/bin/env python3
"""Parses a deliberately small SQLite subset; it must never execute SQL."""
from __future__ import annotations

import re
from dataclasses import dataclass


class SqlSyntaxError(ValueError):
    """Indicates unsupported or malformed SQL syntax."""


@dataclass(frozen=True)
class Token:
    """Represents one SQL word, literal, operator, or punctuation token."""

    kind: str
    value: str


@dataclass(frozen=True)
class StatementInfo:
    """Contains the security-relevant classification of one statement."""

    kind: str
    has_real_where: bool


@dataclass(frozen=True)
class SqlSummary:
    """Contains deterministic facts for an entire SQL input."""

    kind: str
    has_real_where: bool
    statement_count: int
    parsed: bool


_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*")
_NUMBER = re.compile(r"\d+(?:\.\d+)?")
_OPERATIONS = {
    "select", "insert", "replace", "update", "delete", "drop", "truncate",
    "create", "alter", "attach", "detach", "pragma", "vacuum", "reindex",
    "analyze", "begin", "commit", "rollback",
}
_RANK = {
    "select": 0, "insert": 1, "replace": 1, "update": 2, "delete": 2,
    "begin": 3, "commit": 3, "rollback": 3, "create": 4, "alter": 4,
    "drop": 5, "truncate": 5, "attach": 5, "detach": 5, "pragma": 5,
    "vacuum": 5, "reindex": 5, "analyze": 5,
}
_COMPARISONS = {"=", "==", "!=", "<>", "<", ">", "<=", ">="}
_CLAUSE_END = {"group", "order", "having", "limit", "offset", "returning"}


def summarize(source: str) -> SqlSummary:
    """Classifies statements, failing closed for syntax outside the supported subset."""
    try:
        statements = _split_statements(_tokenize(source))
        if not statements:
            raise SqlSyntaxError("empty input")
        classified = tuple(_classify_statement(item) for item in statements)
    except SqlSyntaxError:
        return SqlSummary("unknown", False, 0, False)
    most_restrictive = max(classified, key=lambda item: _RANK[item.kind])
    mutations = tuple(item for item in classified if item.kind in {"update", "delete"})
    meaningful = all(item.has_real_where for item in mutations)
    if not mutations:
        meaningful = any(item.has_real_where for item in classified)
    return SqlSummary(most_restrictive.kind, meaningful, len(statements), True)


def _tokenize(source: str) -> tuple[Token, ...]:
    tokens: list[Token] = []
    index = 0
    while index < len(source):
        char = source[index]
        if char.isspace():
            index += 1
        elif source.startswith("--", index):
            newline = source.find("\n", index)
            index = len(source) if newline < 0 else newline + 1
        elif source.startswith("/*", index):
            end = source.find("*/", index + 2)
            if end < 0:
                raise SqlSyntaxError("unterminated comment")
            index = end + 2
        elif char in "'\"`[":
            token, index = _quoted_token(source, index, char)
            tokens.append(token)
        else:
            plain_token, index = _plain_token(source, index)
            if plain_token is not None:
                tokens.append(plain_token)
    return tuple(tokens)


def _quoted_token(source: str, index: int, opening: str) -> tuple[Token, int]:
    closing = "]" if opening == "[" else opening
    kind = "string" if opening == "'" else "identifier"
    parts: list[str] = []
    cursor = index + 1
    while cursor < len(source):
        if source[cursor] == closing:
            if cursor + 1 < len(source) and source[cursor + 1] == closing:
                parts.append(closing)
                cursor += 2
                continue
            return Token(kind, "".join(parts)), cursor + 1
        parts.append(source[cursor])
        cursor += 1
    raise SqlSyntaxError("unterminated quoted value")


def _plain_token(source: str, index: int) -> tuple[Token | None, int]:
    word = _WORD.match(source, index)
    if word is not None:
        return Token("word", word.group().casefold()), word.end()
    number = _NUMBER.match(source, index)
    if number is not None:
        return Token("number", number.group()), number.end()
    for operator in ("<=", ">=", "!=", "<>", "=="):
        if source.startswith(operator, index):
            return Token("operator", operator), index + len(operator)
    char = source[index]
    if char in "=<>":
        return Token("operator", char), index + 1
    if char in ";(),.*+-":
        return Token("punctuation", char), index + 1
    raise SqlSyntaxError("unsupported token")


def _split_statements(tokens: tuple[Token, ...]) -> tuple[tuple[Token, ...], ...]:
    statements: list[tuple[Token, ...]] = []
    current: list[Token] = []
    for token in tokens:
        if token.kind == "punctuation" and token.value == ";":
            if current:
                statements.append(tuple(current))
                current.clear()
        else:
            current.append(token)
    if current:
        statements.append(tuple(current))
    return tuple(statements)


def _classify_statement(tokens: tuple[Token, ...]) -> StatementInfo:
    if not tokens or tokens[0].kind != "word" or tokens[0].value not in _OPERATIONS:
        raise SqlSyntaxError("unsupported statement")
    kind = tokens[0].value
    where = _where_expression(tokens)
    meaningful = _meaningful_where(where) if where is not None else False
    return StatementInfo(kind, meaningful)


def _where_expression(tokens: tuple[Token, ...]) -> tuple[Token, ...] | None:
    depth = 0
    start: int | None = None
    for index, token in enumerate(tokens):
        depth += _depth_change(token)
        if depth < 0:
            raise SqlSyntaxError("unbalanced parentheses")
        if depth == 0 and token.kind == "word":
            if token.value == "where":
                if start is not None:
                    raise SqlSyntaxError("duplicate WHERE")
                start = index + 1
            elif start is not None and token.value in _CLAUSE_END:
                return tokens[start:index]
    if depth != 0:
        raise SqlSyntaxError("unbalanced parentheses")
    return tokens[start:] if start is not None else None


def _depth_change(token: Token) -> int:
    if token.kind != "punctuation":
        return 0
    return 1 if token.value == "(" else -1 if token.value == ")" else 0


def _meaningful_where(tokens: tuple[Token, ...]) -> bool:
    expression = _strip_outer_parentheses(tokens)
    if not expression:
        raise SqlSyntaxError("empty WHERE")
    groups = _split_conjunction(expression)
    return any(_meaningful_atom(group) for group in groups)


def _strip_outer_parentheses(tokens: tuple[Token, ...]) -> tuple[Token, ...]:
    while (
        len(tokens) >= 2
        and tokens[0] == Token("punctuation", "(")
        and tokens[-1] == Token("punctuation", ")")
    ):
        depth = 0
        wraps_all = True
        for index, token in enumerate(tokens):
            depth += _depth_change(token)
            if depth == 0 and index != len(tokens) - 1:
                wraps_all = False
                break
        if not wraps_all:
            break
        tokens = tokens[1:-1]
    return tokens


def _split_conjunction(tokens: tuple[Token, ...]) -> tuple[tuple[Token, ...], ...]:
    groups: list[tuple[Token, ...]] = []
    current: list[Token] = []
    depth = 0
    for token in tokens:
        depth += _depth_change(token)
        if token.kind == "word" and token.value == "or":
            raise SqlSyntaxError("OR is outside the supported subset")
        if depth == 0 and token.kind == "word" and token.value == "and":
            groups.append(tuple(current))
            current.clear()
        else:
            current.append(token)
    groups.append(tuple(current))
    return tuple(groups)


def _meaningful_atom(tokens: tuple[Token, ...]) -> bool:
    atom = _strip_outer_parentheses(tokens)
    if _is_null_test(atom):
        return True
    if len(atom) != 3 or atom[1].kind != "operator" or atom[1].value not in _COMPARISONS:
        raise SqlSyntaxError("unsupported WHERE predicate")
    left, right = atom[0], atom[2]
    if left.kind not in {"word", "identifier", "number", "string"}:
        raise SqlSyntaxError("unsupported comparison operand")
    if right.kind not in {"word", "identifier", "number", "string"}:
        raise SqlSyntaxError("unsupported comparison operand")
    return not (left.kind == right.kind and left.value == right.value)


def _is_null_test(tokens: tuple[Token, ...]) -> bool:
    if len(tokens) == 3:
        return tokens[0].kind in {"word", "identifier"} and tokens[1:] == (
            Token("word", "is"), Token("word", "null")
        )
    return len(tokens) == 4 and tokens[0].kind in {"word", "identifier"} and tokens[1:] == (
        Token("word", "is"), Token("word", "not"), Token("word", "null")
    )
