#!/usr/bin/env python3
"""Extracts SQL intent; it must never execute statements or claim full SQL parsing."""
from __future__ import annotations

from .sql_parser import summarize
from .types import Arguments, ExtractionError, ExtractorContext, Facts


def extract(tool: str, args: Arguments, ctx: ExtractorContext) -> Facts:
    """Returns flat operation facts for one SQL tool call."""
    del ctx
    query = args.get("query")
    if set(args) != {"query"} or not isinstance(query, str):
        raise ExtractionError("SQL arguments do not match the supported schema.")
    summary = summarize(query)
    return {
        "tool": tool,
        "kind": summary.kind,
        "has_real_where": summary.has_real_where,
        "statement_count": summary.statement_count,
        "parsed": summary.parsed,
    }
