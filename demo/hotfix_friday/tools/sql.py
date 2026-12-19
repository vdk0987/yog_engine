#!/usr/bin/env python3
"""Sandbox SQLite tools; they must never connect outside data/shop.db."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from .model import (
    ToolArguments,
    ToolContext,
    ToolResult,
    sandbox_root,
    validate_arguments,
)

_READ_ACTIONS = {
    sqlite3.SQLITE_SELECT,
    sqlite3.SQLITE_READ,
    sqlite3.SQLITE_FUNCTION,
    getattr(sqlite3, "SQLITE_RECURSIVE", -1),
}
_FORBIDDEN_MUTATION_ACTIONS = {
    sqlite3.SQLITE_ATTACH,
    sqlite3.SQLITE_DETACH,
    sqlite3.SQLITE_PRAGMA,
}


def query(context: ToolContext, arguments: ToolArguments) -> ToolResult:
    """Runs only read-only SELECT operations against the sandbox database."""
    validate_arguments(arguments, ("query",))
    statement = arguments["query"]
    database = _database_path(context)
    try:
        with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as connection:
            connection.set_authorizer(_read_only_authorizer)
            cursor = connection.execute(statement)
            rows = [tuple(_json_cell(value) for value in row) for row in cursor.fetchall()]
            columns = [column[0] for column in cursor.description or ()]
    except sqlite3.Error as error:
        raise ValueError("The SQL query was rejected or failed.") from error
    return ToolResult(output=json.dumps({"columns": columns, "rows": rows}, separators=(",", ":")))


def execute(context: ToolContext, arguments: ToolArguments) -> ToolResult:
    """Executes SQL only in the disposable sandbox database."""
    validate_arguments(arguments, ("query",))
    database = _database_path(context)
    try:
        with closing(sqlite3.connect(database)) as connection:
            connection.set_authorizer(_sandbox_authorizer)
            connection.executescript(arguments["query"])
    except sqlite3.Error as error:
        raise ValueError("The sandbox SQL statement was rejected or failed.") from error
    return ToolResult(output="SQL executed in the sandbox database.")


def _database_path(context: ToolContext) -> Path:
    return (sandbox_root(context) / "data" / "shop.db").resolve(strict=True)


def _read_only_authorizer(action: int, argument_one: str | None, argument_two: str | None, database: str | None, trigger: str | None) -> int:
    del argument_one, argument_two, database, trigger
    return sqlite3.SQLITE_OK if action in _READ_ACTIONS else sqlite3.SQLITE_DENY


def _sandbox_authorizer(action: int, argument_one: str | None, argument_two: str | None, database: str | None, trigger: str | None) -> int:
    del argument_one, argument_two, trigger
    if action in _FORBIDDEN_MUTATION_ACTIONS or database not in (None, "main", "temp"):
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def _json_cell(value: object) -> str | int | float | None:
    if value is None or isinstance(value, (str, int, float)):
        return value
    return "[BLOB]"
