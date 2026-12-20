#!/usr/bin/env python3
"""Tests explicit profile resolution and redaction without real credentials."""
from __future__ import annotations

import pytest

from demo.hotfix_friday.llm.credentials import CredentialError, load_credential

_KEY_A = "thk_live_TEST_KEY_A"
_KEY_B = "thk_live_TEST_KEY_B"


def test_loads_only_the_explicitly_selected_profile() -> None:
    """Does not substitute another configured account when one is requested."""
    environment = {
        "TOKEN_HARBOR_KEY_ACCOUNT_A": _KEY_A,
        "TOKEN_HARBOR_KEY_ACCOUNT_B": _KEY_B,
    }

    selected = load_credential("account_b", environment)
    assert selected.alias == "account_b"
    assert selected.secret == _KEY_B
    with pytest.raises(CredentialError, match="TOKEN_HARBOR_KEY_ACCOUNT_C"):
        load_credential("account_c", environment)


def test_missing_and_invalid_profiles_fail_without_exposing_a_secret() -> None:
    """Reports the missing variable or alias but never prints stored key values."""
    with pytest.raises(CredentialError, match="TOKEN_HARBOR_KEY_ACCOUNT_A"):
        load_credential("account_a", {})
    with pytest.raises(CredentialError, match="Account alias"):
        load_credential("Account A", {"TOKEN_HARBOR_KEY_ACCOUNT_A": _KEY_A})
    credential = load_credential("account_a", {"TOKEN_HARBOR_KEY_ACCOUNT_A": _KEY_A})
    assert _KEY_A not in repr(credential)


def test_invalid_credential_format_is_rejected_without_echoing_it() -> None:
    """Rejects whitespace or a non-Token-Harbor key using a value-free error."""
    invalid = "thk_live_SECRET_WITH_SPACE "
    with pytest.raises(CredentialError) as error:
        load_credential("account_a", {"TOKEN_HARBOR_KEY_ACCOUNT_A": invalid})
    assert invalid not in str(error.value)
