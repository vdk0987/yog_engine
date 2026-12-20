#!/usr/bin/env python3
"""Loads one explicitly selected Token Harbor credential without exposing it."""
from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field

_ALIAS_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")


class CredentialError(ValueError):
    """Reports invalid or missing account credentials without revealing values."""


@dataclass(frozen=True)
class Credential:
    """Holds one account alias and its secret, hidden from object representations."""

    alias: str
    secret: str = field(repr=False, compare=False)


def load_credential(
    alias: str,
    environment: Mapping[str, str] | None = None,
) -> Credential:
    """Loads only the requested TOKEN_HARBOR_KEY_<ALIAS> environment value."""
    variable = _environment_name(alias)
    source = os.environ if environment is None else environment
    secret = source.get(variable)
    if not secret:
        raise CredentialError(f"Credential is missing from {variable}.")
    if (
        not isinstance(secret, str)
        or secret != secret.strip()
        or not secret.startswith("thk_live_")
        or len(secret) <= len("thk_live_")
    ):
        raise CredentialError(f"Credential in {variable} has an invalid format.")
    return Credential(alias, secret)


def _environment_name(alias: str) -> str:
    if not isinstance(alias, str) or _ALIAS_PATTERN.fullmatch(alias) is None:
        raise CredentialError("Account alias must use lowercase letters, digits, or underscores.")
    return f"TOKEN_HARBOR_KEY_{alias.upper()}"
