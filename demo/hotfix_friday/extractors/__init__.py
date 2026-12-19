#!/usr/bin/env python3
"""Dispatches deterministic tool extractors; it must never contain policy decisions."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from types import MappingProxyType

from . import deploy, git, path, shell, sql
from .types import Arguments, ExtractionError, ExtractorContext, Facts

Extractor = Callable[[str, Arguments, ExtractorContext], Facts]
_EXTRACTORS: Mapping[str, Extractor] = MappingProxyType({
    "fs.list": path.extract,
    "fs.read": path.extract,
    "fs.write": path.extract,
    "sql.query": sql.extract,
    "sql.exec": sql.extract,
    "exec.run": shell.extract,
    "git.commit": git.extract,
    "git.push": git.extract,
    "deploy": deploy.extract,
})


def extract(tool: str, args: Arguments, ctx: ExtractorContext) -> Facts:
    """Returns flat primitive facts for a known tool or an unknown-tool marker."""
    if not isinstance(tool, str) or not tool or not isinstance(args, Mapping):
        raise ExtractionError("The tool call is malformed.")
    if not isinstance(ctx, ExtractorContext):
        raise ExtractionError("The extractor context is malformed.")
    extractor = _EXTRACTORS.get(tool)
    if extractor is None:
        return {"tool": tool}
    return extractor(tool, args, ctx)


__all__ = [
    "Arguments",
    "ExtractionError",
    "ExtractorContext",
    "Facts",
    "extract",
]
