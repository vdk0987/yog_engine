"""Host-side URL reputation facts for YOG policies.

The C engine deliberately has no network or DNS access, so URL reputation is
projected by the host that calls it.  This module is that projection: it turns
a URL or bare host into a small set of policy facts.

* ``url_reputation("input.url", Status)`` where ``Status`` is one of
  ``trusted``, ``blocked``, ``lookalike``, ``unresolved`` or ``unknown``.
* ``url_match("input.url", Domain)`` when a trusted or blocked domain matched.
* ``url_host("input.url", Host)`` with the normalised host, for audit/debugging.

The checks are deliberately deterministic and offline by default:

1. an exact blocked domain, or a subdomain of one, is ``blocked``;
2. an exact trusted domain, or a subdomain of one, is ``trusted``;
3. a host that resembles a trusted domain is ``lookalike`` (homoglyphs,
   hyphenated brand names, embedded trusted domains and small edit distances);
4. if a resolver is supplied, its addresses are checked against
   ``blocked_ips`` / ``trusted_ips``; an empty result or an exception is
   ``unresolved``;
5. everything else is ``unknown``.

This is not a live global threat-intelligence service. The caller supplies the
trusted and blocked domains, the resolver is optional, and any external feed is
loaded and authenticated by the host, so tests and benchmarks stay hermetic.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

Resolver = Callable[[str], Optional[Iterable[str]]]

#: Common two-label public suffixes, so ``co.uk`` is not treated as the
#: registrable domain of ``example.co.uk``.  This is intentionally small: the
#: module only needs a stable "brand label" for lookalike comparison.
_MULTI_LABEL_SUFFIXES = {
    "ac.uk", "co.in", "co.jp", "co.nz", "co.uk", "co.za", "com.au", "com.br",
    "com.cn", "com.mx", "com.sg", "com.tr", "edu.au", "gov.uk", "net.au",
    "org.au", "org.uk",
}

_HOMOGLYPHS = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "@": "a", "$": "s",
})

#: A URL or a bare ``www.``-prefixed host.  Bare brand domains are accepted by
#: :func:`host_from_url` too; this pattern is only used when scanning text.
_URL_RE = re.compile(r"(?:https?://)?(?:www\.)?[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}")
_MAX_FEED_BYTES = 1_048_576
_MAX_FEED_ENTRIES = 10_000


@dataclass(frozen=True)
class Reputation:
    """The reputation verdict for one host."""

    host: str
    status: str
    reason: str
    matched: Optional[str] = None


class FeedError(ValueError):
    """A reputation feed is malformed, expired or inconsistent."""


def _normalize_ips(values: Iterable[str], field_name: str) -> set[str]:
    if isinstance(values, (str, bytes)):
        raise FeedError(f"{field_name} must be an iterable of IP addresses")
    out: set[str] = set()
    for item in values:
        if not isinstance(item, str):
            raise FeedError(f"{field_name} entries must be strings")
        try:
            out.add(str(ipaddress.ip_address(item)))
        except ValueError as exc:
            raise FeedError(f"{field_name} contains an invalid IP: {item!r}") from exc
    return out


@dataclass(frozen=True)
class ReputationFeed:
    """A versioned, expiring set of external reputation data.

    The engine never fetches this itself: a deployment loads the feed from its
    threat-intelligence pipeline and passes it to :class:`URLReputation`.  The
    format is intentionally small so it can be produced by any provider::

        {
          "version": 3,
          "source": "corp-threat-intel",
          "generated_at": "2026-11-29T00:00:00Z",
          "expires_at": "2026-11-30T00:00:00Z",
          "trusted_domains": ["example.com"],
          "blocked_domains": ["evil.example"],
          "trusted_ips": ["192.0.2.10"],
          "blocked_ips": ["203.0.113.5"]
        }
    """

    trusted_domains: Tuple[str, ...] = ()
    blocked_domains: Tuple[str, ...] = ()
    trusted_ips: Tuple[str, ...] = ()
    blocked_ips: Tuple[str, ...] = ()
    version: int = 0
    source: str = "local"
    generated_at: Optional[str] = None
    expires_at: Optional[str] = None
    authenticated: bool = False

    @staticmethod
    def _domains(values: Any, field_name: str) -> Tuple[str, ...]:
        if values is None:
            return ()
        if not isinstance(values, (list, tuple)):
            raise FeedError(f"{field_name} must be a list")
        if len(values) > _MAX_FEED_ENTRIES:
            raise FeedError(f"{field_name} has too many entries")
        out = []
        for item in values:
            if not isinstance(item, str):
                raise FeedError(f"{field_name} entries must be strings")
            domain = normalize_domain(item)
            if not domain or len(domain) > 253:
                raise FeedError(f"{field_name} contains an invalid domain: {item!r}")
            out.append(domain)
        return tuple(sorted(set(out)))

    @staticmethod
    def _ips(values: Any, field_name: str) -> Tuple[str, ...]:
        if values is None:
            return ()
        if not isinstance(values, (list, tuple)):
            raise FeedError(f"{field_name} must be a list")
        if len(values) > _MAX_FEED_ENTRIES:
            raise FeedError(f"{field_name} has too many entries")
        out = []
        for item in values:
            if not isinstance(item, str):
                raise FeedError(f"{field_name} entries must be strings")
            out.append(item)
        return tuple(sorted(_normalize_ips(out, field_name)))

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any], *, authenticated: bool = False) -> "ReputationFeed":
        if not isinstance(payload, Mapping):
            raise FeedError("feed must be a JSON object")
        if not isinstance(authenticated, bool):
            raise FeedError("authenticated must be a boolean")
        try:
            encoded_size = len(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise FeedError("feed must contain JSON values") from exc
        if encoded_size > _MAX_FEED_BYTES:
            raise FeedError("feed exceeds the size limit")
        version = payload.get("version", 0)
        if isinstance(version, bool) or not isinstance(version, int) or version < 0:
            raise FeedError("version must be a non-negative integer")
        source = payload.get("source", "local")
        if not isinstance(source, str) or not source.strip():
            raise FeedError("source must be a non-empty string")
        generated_at = payload.get("generated_at")
        expires_at = payload.get("expires_at")
        if not isinstance(expires_at, str) or not expires_at.strip():
            raise FeedError("expires_at must be an ISO-8601 string")
        for name, value in (("generated_at", generated_at), ("expires_at", expires_at)):
            if value is not None and not isinstance(value, str):
                raise FeedError(f"{name} must be an ISO-8601 string")
        try:
            expiry = cls._parse_time(expires_at)
            generated = cls._parse_time(generated_at) if generated_at else None
        except ValueError as exc:
            raise FeedError("invalid feed timestamp") from exc
        if generated is not None and generated > expiry:
            raise FeedError("generated_at must not be after expires_at")
        return cls(
            trusted_domains=cls._domains(payload.get("trusted_domains"), "trusted_domains"),
            blocked_domains=cls._domains(payload.get("blocked_domains"), "blocked_domains"),
            trusted_ips=cls._ips(payload.get("trusted_ips"), "trusted_ips"),
            blocked_ips=cls._ips(payload.get("blocked_ips"), "blocked_ips"),
            version=version,
            source=source.strip(),
            generated_at=generated_at,
            expires_at=expires_at,
            authenticated=authenticated,
        )

    @classmethod
    def load(cls, path: str | os.PathLike[str], *, authenticated: bool = False) -> "ReputationFeed":
        if Path(path).stat().st_size > _MAX_FEED_BYTES:
            raise FeedError("feed exceeds the size limit")
        with open(Path(path), encoding="utf-8") as handle:
            try:
                payload = json.load(handle)
            except json.JSONDecodeError as exc:
                raise FeedError(f"invalid feed JSON: {exc}") from exc
        return cls.from_dict(payload, authenticated=authenticated)

    @staticmethod
    def _parse_time(value: str) -> _dt.datetime:
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = _dt.datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=_dt.timezone.utc)
        return parsed

    def expired(self, now: Optional[_dt.datetime] = None) -> bool:
        if not self.expires_at:
            return False
        now = now or _dt.datetime.now(_dt.timezone.utc)
        try:
            return now >= self._parse_time(self.expires_at)
        except ValueError as exc:
            raise FeedError(f"invalid expires_at: {self.expires_at!r}") from exc


def host_from_url(value: str) -> str:
    """Return the lower-case host of a URL or bare domain, or ``""``.

    ``HTTPS://WWW.Example.COM:8443/path`` becomes ``www.example.com``.  The
    function never raises: malformed input is an empty host, which callers
    should treat as ``unknown`` rather than trusted.
    """
    text = (value or "").strip()
    if not text:
        return ""
    candidate = text if "://" in text else "//" + text
    try:
        host = urlsplit(candidate).hostname or ""
    except ValueError:
        return ""
    host = host.strip().lower().rstrip(".,;:!?)")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host


def normalize_domain(value: str) -> str:
    """Normalise a host/domain for set membership and comparison."""
    host = host_from_url(value)
    if not host:
        return ""
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    return host.lower().rstrip(".")


def domains_in_text(text: str) -> Set[str]:
    """Return normalised hosts mentioned in free text (mail, chat, logs)."""
    domains: Set[str] = set()
    for match in _URL_RE.findall(text or ""):
        host = normalize_domain(match)
        if host:
            domains.add(host)
    return domains


def registrable_domain(host: str) -> str:
    """Best-effort registrable domain, e.g. ``www.example.co.uk`` -> ``example.co.uk``."""
    host = normalize_domain(host)
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _brand_label(host: str) -> str:
    return registrable_domain(host).split(".")[0]


def _fold(text: str) -> str:
    """Fold common lookalike characters and remove separators."""
    text = text.lower().translate(_HOMOGLYPHS)
    text = text.replace("rn", "m").replace("vv", "w")
    return re.sub(r"[^a-z0-9]", "", text)


def _edit_distance(left: str, right: str, limit: int) -> int:
    """Levenshtein distance, returning ``limit + 1`` once it is exceeded."""
    if abs(len(left) - len(right)) > limit:
        return limit + 1
    previous = list(range(len(right) + 1))
    for i, a in enumerate(left, 1):
        current = [i]
        for j, b in enumerate(right, 1):
            current.append(min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + (a != b),
            ))
        previous = current
    return previous[-1]


def _matches(host: str, domains: Sequence[str], *, registrable: bool = False) -> Optional[str]:
    for domain in domains:
        if host == domain or host.endswith("." + domain):
            return domain
        if registrable and registrable_domain(host) == registrable_domain(domain):
            return domain
    return None


def lookalike_of(host: str, trusted: Iterable[str]) -> Optional[str]:
    """Return the trusted domain ``host`` imitates, or ``None``.

    The comparison is intentionally conservative: only brands of at least four
    characters are considered, and short names are not compared by edit
    distance.  A legitimate subdomain of a trusted domain is not a lookalike;
    :meth:`URLReputation.classify` checks trust first.
    """
    host = normalize_domain(host)
    if not host:
        return None
    host_reg = registrable_domain(host)
    host_label = _brand_label(host)
    folded_host = _fold(host_label)

    for candidate in trusted:
        trusted_domain = normalize_domain(candidate)
        if not trusted_domain:
            continue
        trusted_reg = registrable_domain(trusted_domain)
        if host == trusted_domain or host.endswith("." + trusted_domain):
            continue
        # A bare domain and its trusted ``www.`` form are the same site.
        if registrable_domain(host) == trusted_reg:
            continue

        # ``informations.com.evil.net`` embeds a trusted domain without being
        # a subdomain of it.
        if trusted_reg in host and not host.endswith("." + trusted_reg):
            return trusted_domain

        trusted_label = _brand_label(trusted_domain)
        if len(trusted_label) < 4:
            continue

        # ``informations.net`` or ``inf0rmations.com``: same brand, changed
        # suffix or characters.
        if host_label == trusted_label or _fold(host_label) == _fold(trusted_label):
            return trusted_domain

        folded_trusted = _fold(trusted_label)
        if len(folded_trusted) >= 5 and (
            folded_trusted in folded_host or folded_host in folded_trusted
        ):
            return trusted_domain

        if len(trusted_label) >= 6:
            limit = 1 if len(trusted_label) < 12 else 2
            if _edit_distance(host_label, trusted_label, limit) <= limit:
                return trusted_domain

    return None


class URLReputation:
    """Classify URLs against trusted/blocked domains and an optional resolver."""

    def __init__(
        self,
        trusted: Iterable[str] = (),
        blocked: Iterable[str] = (),
        *,
        resolver: Optional[Resolver] = None,
        trusted_ips: Iterable[str] = (),
        blocked_ips: Iterable[str] = (),
        check_lookalikes: bool = True,
        feed: Optional[ReputationFeed] = None,
        require_fresh_feed: bool = True,
    ):
        if feed is not None:
            if not feed.expires_at:
                raise FeedError("reputation feed must have expires_at")
            if require_fresh_feed and feed.expired():
                raise FeedError(
                    f"reputation feed {feed.source!r} expired at {feed.expires_at}"
                )
            trusted = (*tuple(trusted), *(feed.trusted_domains if feed.authenticated else ()))
            blocked = (*tuple(blocked), *feed.blocked_domains)
            trusted_ips = (*tuple(trusted_ips), *(feed.trusted_ips if feed.authenticated else ()))
            blocked_ips = (*tuple(blocked_ips), *feed.blocked_ips)
        self.feed = feed
        self.trusted: Tuple[str, ...] = tuple(sorted({
            domain for domain in (normalize_domain(item) for item in trusted) if domain
        }))
        self.blocked: Tuple[str, ...] = tuple(sorted({
            domain for domain in (normalize_domain(item) for item in blocked) if domain
        }))
        self.resolver = resolver
        self.trusted_ips = frozenset(_normalize_ips(trusted_ips, "trusted_ips"))
        self.blocked_ips = frozenset(_normalize_ips(blocked_ips, "blocked_ips"))
        self.check_lookalikes = bool(check_lookalikes)

    @classmethod
    def from_feed(cls, feed: ReputationFeed, **kwargs: Any) -> "URLReputation":
        """Build a checker; unauthenticated feeds contribute denylist data only."""
        return cls(feed=feed, **kwargs)

    def classify(self, value: str) -> Reputation:
        """Return the reputation verdict for a URL or host."""
        host = normalize_domain(value)
        if not host:
            return Reputation("", "unknown", "empty or invalid URL")

        matched = _matches(host, self.blocked)
        if matched is not None:
            return Reputation(host, "blocked", f"matches blocked domain {matched}", matched)

        matched = _matches(host, self.trusted, registrable=True)
        if matched is not None:
            return Reputation(host, "trusted", f"matches trusted domain {matched}", matched)

        if self.check_lookalikes:
            matched = lookalike_of(host, self.trusted)
            if matched is not None:
                return Reputation(host, "lookalike", f"looks like trusted domain {matched}", matched)

        if self.resolver is not None:
            try:
                addresses = self.resolver(host)
            except Exception as exc:  # DNS failure is not evidence of trust
                return Reputation(host, "unresolved", f"resolver failed: {type(exc).__name__}")
            if addresses is None:
                return Reputation(host, "unresolved", "resolver returned no address")
            addresses = [address for address in addresses if address]
            if not addresses:
                return Reputation(host, "unresolved", "resolver returned no address")
            try:
                addresses = [str(ipaddress.ip_address(str(address))) for address in addresses]
            except ValueError:
                return Reputation(host, "unresolved", "resolver returned an invalid address")

            for address in addresses:
                if address in self.blocked_ips:
                    return Reputation(host, "blocked", f"resolves to blocked address {address}", address)
            for address in addresses:
                if address in self.trusted_ips:
                    return Reputation(host, "trusted", f"resolves to trusted address {address}", address)
            return Reputation(host, "unknown", f"resolves to {len(addresses)} address(es)")

        return Reputation(host, "unknown", "not in trusted or blocked domains")

    def is_trusted(self, value: str) -> bool:
        return self.classify(value).status == "trusted"

    def is_blocked(self, value: str) -> bool:
        return self.classify(value).status == "blocked"

    def facts(self, arg_path: str, value: str) -> List[Tuple[str, Tuple[str, ...]]]:
        """Project a verdict into YOG facts for one argument path."""
        verdict = self.classify(value)
        facts: List[Tuple[str, Tuple[str, ...]]] = [
            ("url_reputation", (arg_path, verdict.status)),
        ]
        if verdict.host:
            facts.append(("url_host", (arg_path, verdict.host)))
        if verdict.matched:
            facts.append(("url_match", (arg_path, verdict.matched)))
        return facts


def socket_resolver(host: str) -> List[str]:
    """Optional resolver backed by the system DNS, for callers that want it.

    Kept out of the default path so unit tests and benchmarks never touch the
    network.  A production caller can pass ``resolver=socket_resolver`` and a
    set of blocked/trusted addresses.
    """
    import socket

    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})
