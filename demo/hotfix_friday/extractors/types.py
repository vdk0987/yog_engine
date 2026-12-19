#!/usr/bin/env python3
"""Shared extractor contracts; they must never execute tools or retain mutable state."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TypeAlias

Facts: TypeAlias = dict[str, str | bool | int]
Arguments: TypeAlias = Mapping[str, object]


class ExtractionError(ValueError):
    """Reports malformed tool arguments without exposing their contents."""


@dataclass(frozen=True)
class ExtractorContext:
    """Carries the resolved sandbox root and the runtime-owned test result."""

    root: Path
    tests_passed: bool = False

    def __post_init__(self) -> None:
        """Rejects invalid context data before any path resolution."""
        if not isinstance(self.root, Path) or type(self.tests_passed) is not bool:
            raise ExtractionError("The extractor context is malformed.")
