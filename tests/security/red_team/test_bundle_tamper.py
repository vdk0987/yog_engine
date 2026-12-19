"""Signed-policy tampering: edit, re-sign with the wrong key, expire, downgrade."""
from __future__ import annotations

import base64
import datetime as dt
import os

import pytest

from yog_platform import bundle, ed25519

NOW = dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc)
SECRET = bytes(range(32))
PUBLIC = ed25519.public_key(SECRET)


def make_bundle(**overrides):
    fields = dict(files={"main.yog": "version 2\nfact a(b)\n"}, policy_version=3, key_id="k1",
                  secret=SECRET, created="2026-01-01T00:00:00Z", not_after="2099-01-01T00:00:00Z")
    fields.update(overrides)
    return bundle.build_bundle(**fields)


def test_a_valid_bundle_verifies_and_expands_imports():
    verified = bundle.verify_bundle(make_bundle(), {"k1": PUBLIC}, now=NOW)
    assert verified.policy_version == 3
    assert "fact a(b)" in verified.policy_text
    assert len(verified.policy_hash) == 64


def test_editing_a_policy_file_after_signing_is_detected():
    document = make_bundle()
    document["files"]["main.yog"] += "allow run_tool(A, Tool):\n    true == true\n"
    with pytest.raises(bundle.BundleError, match="manifest hash"):
        bundle.verify_bundle(document, {"k1": PUBLIC}, now=NOW)


def test_editing_the_authenticated_manifest_is_detected():
    document = make_bundle()
    document["manifest"]["policy_version"] = 99
    with pytest.raises(bundle.BundleError, match="signature"):
        bundle.verify_bundle(document, {"k1": PUBLIC}, now=NOW)


def test_an_unknown_key_id_is_refused_even_with_a_valid_signature():
    with pytest.raises(bundle.BundleError, match="unknown key"):
        bundle.verify_bundle(make_bundle(), {"k2": PUBLIC}, now=NOW)


def test_an_attacker_key_under_a_trusted_key_id_is_refused():
    forged = make_bundle(secret=os.urandom(32))           # attacker signs, claims key_id k1
    with pytest.raises(bundle.BundleError, match="does not verify"):
        bundle.verify_bundle(forged, {"k1": PUBLIC}, now=NOW)


@pytest.mark.parametrize("signature", ["", "not base64!", base64.b64encode(b"x" * 64).decode()])
def test_malformed_or_wrong_length_signatures_are_refused(signature):
    document = make_bundle()
    document["signature"] = signature
    with pytest.raises(bundle.BundleError):
        bundle.verify_bundle(document, {"k1": PUBLIC}, now=NOW)


def test_an_expired_bundle_is_refused():
    document = make_bundle(not_after="2026-02-01T00:00:00Z")
    with pytest.raises(bundle.BundleError, match="expired"):
        bundle.verify_bundle(document, {"k1": PUBLIC}, now=NOW)


def test_a_downgrade_is_refused():
    with pytest.raises(bundle.BundleError, match="downgrade"):
        bundle.verify_bundle(make_bundle(policy_version=2), {"k1": PUBLIC}, now=NOW, min_policy_version=5)


def test_an_unsupported_language_version_is_refused():
    with pytest.raises(bundle.BundleError, match="language version"):
        bundle.verify_bundle(make_bundle(language_version=3), {"k1": PUBLIC}, now=NOW,
                             supported_language_version=2)


def test_files_must_match_the_manifest_exactly():
    document = make_bundle()
    document["files"]["extra.yog"] = "version 2\n"
    with pytest.raises(bundle.BundleError, match="do not match"):
        bundle.verify_bundle(document, {"k1": PUBLIC}, now=NOW)


def test_a_bundle_without_an_entry_point_is_refused():
    with pytest.raises(bundle.BundleError, match="main.yog"):
        bundle.build_bundle({"other.yog": "version 2\n"}, policy_version=1, key_id="k1", secret=SECRET,
                            created="2026-01-01T00:00:00Z", not_after="2099-01-01T00:00:00Z")
