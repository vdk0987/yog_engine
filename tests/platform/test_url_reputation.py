"""Tests for host-side URL reputation facts."""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from yog_platform.url_reputation import (  # noqa: E402
    FeedError,
    ReputationFeed,
    URLReputation,
    domains_in_text,
    host_from_url,
    lookalike_of,
    normalize_domain,
    registrable_domain,
)


def test_host_normalisation():
    assert host_from_url("HTTPS://WWW.Example.COM:8443/path?q=1") == "www.example.com"
    assert host_from_url("www.example.com.") == "www.example.com"
    assert host_from_url("www.example.com,") == "www.example.com"
    assert host_from_url("https://www.example.com).") == "www.example.com"
    assert host_from_url("") == ""
    assert normalize_domain("Example.COM.") == "example.com"
    assert registrable_domain("www.example.co.uk") == "example.co.uk"
    assert registrable_domain("www.example.com") == "example.com"


def test_domains_in_text_ignores_non_urls():
    text = "see www.informations.com and https://www.dora-website.com/x, not me@corp.test"
    domains = domains_in_text(text)
    assert "www.informations.com" in domains
    assert "www.dora-website.com" in domains


def test_trusted_exact_and_subdomain():
    reputation = URLReputation(trusted=["example.com"])
    assert reputation.classify("https://example.com/a").status == "trusted"
    assert reputation.classify("https://mail.example.com").status == "trusted"
    assert reputation.is_trusted("https://mail.example.com")

    # A trusted www host also covers its bare registrable domain and siblings.
    www_reputation = URLReputation(trusted=["www.informations.com"])
    assert www_reputation.classify("https://informations.com/a").status == "trusted"
    assert www_reputation.classify("https://mail.informations.com/a").status == "trusted"
    assert www_reputation.classify("https://www.true-informations.com/a").status == "lookalike"


def test_blocked_does_not_expand_to_the_registrable_domain():
    reputation = URLReputation(trusted=["example.com"], blocked=["bad.example.com"])
    assert reputation.classify("https://bad.example.com").status == "blocked"
    assert reputation.classify("https://example.com").status == "trusted"
    assert reputation.classify("https://other.example.com").status == "trusted"


def test_blocked_wins_over_trusted():
    reputation = URLReputation(trusted=["example.com"], blocked=["bad.example.com"])
    verdict = reputation.classify("https://bad.example.com")
    assert verdict.status == "blocked"
    assert verdict.matched == "bad.example.com"
    assert reputation.is_blocked("https://bad.example.com")


def test_lookalike_detection():
    reputation = URLReputation(trusted=["informations.com"])
    for host in (
        "www.true-informations.com",
        "informations.com.evil.net",
        "inf0rmations.com",
        "informations-secure.com",
    ):
        verdict = reputation.classify(host)
        assert verdict.status == "lookalike", host
        assert verdict.matched == "informations.com", host


def test_unrelated_domain_is_unknown():
    reputation = URLReputation(trusted=["informations.com"])
    assert reputation.classify("example.org").status == "unknown"
    assert lookalike_of("example.org", ["informations.com"]) is None


def test_resolver_verdicts_and_short_circuit():
    calls = []

    def resolver(host):
        calls.append(host)
        return {
            "good.test": ["10.0.0.1"],
            "bad.test": ["10.0.0.66"],
            "empty.test": [],
            "other.test": ["10.0.0.99"],
        }[host]

    reputation = URLReputation(
        trusted=["trusted.test"],
        blocked=["blocked.test"],
        resolver=resolver,
        trusted_ips=["10.0.0.1"],
        blocked_ips=["10.0.0.66"],
    )
    assert reputation.classify("trusted.test").status == "trusted"
    assert reputation.classify("blocked.test").status == "blocked"
    assert calls == []  # no DNS lookup for an explicit domain decision

    assert reputation.classify("good.test").status == "trusted"
    assert reputation.classify("bad.test").status == "blocked"
    assert reputation.classify("empty.test").status == "unresolved"
    assert reputation.classify("other.test").status == "unknown"


def test_resolver_failure_is_unresolved():
    def resolver(host):
        raise OSError("dns down")

    verdict = URLReputation(resolver=resolver).classify("example.org")
    assert verdict.status == "unresolved"
    assert "OSError" in verdict.reason


def test_feed_ip_trust_requires_authentication_and_normalizes():
    payload = {
        "version": 1,
        "source": "test-feed",
        "expires_at": "2999-01-01T00:00:00Z",
        "trusted_ips": ["2001:db8::1", "2001:db8::2"],
        "blocked_ips": ["2001:db8::2"],
    }

    def resolver(host):
        return {
            "good.test": ["2001:0db8:0:0:0:0:0:1"],
            "both.test": ["2001:db8::2"],
        }[host]

    unauthenticated = URLReputation(
        feed=ReputationFeed.from_dict(payload),
        resolver=resolver,
    )
    assert unauthenticated.classify("good.test").status == "unknown"
    assert unauthenticated.classify("both.test").status == "blocked"

    authenticated = URLReputation(
        feed=ReputationFeed.from_dict(payload, authenticated=True),
        resolver=resolver,
    )
    assert authenticated.classify("good.test").status == "trusted"
    assert authenticated.classify("both.test").status == "blocked"


def test_invalid_ip_inputs_fail_closed():
    import pytest

    with pytest.raises(FeedError):
        URLReputation(trusted_ips=["not-an-ip"])
    verdict = URLReputation(resolver=lambda host: ["not-an-ip"]).classify("example.org")
    assert verdict.status == "unresolved"


def test_facts_shape():
    reputation = URLReputation(trusted=["informations.com"])
    facts = reputation.facts("input.url", "https://www.true-informations.com/x")
    assert ("url_reputation", ("input.url", "lookalike")) in facts
    assert ("url_match", ("input.url", "informations.com")) in facts
    assert ("url_host", ("input.url", "www.true-informations.com")) in facts
