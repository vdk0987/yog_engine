"""Argument-level information-flow (taint) tracking for YOG.

Tracks labeled sensitive values returned by source tools (e.g., ``credential``,
``pii``, ``secret``) and inspects outgoing tool-call arguments recursively.
When a tainted value appears in an argument -- either literally, as a substring
for tokens of length >= ``min_token_len``, or inside a common encoding such as
URL/HTML escaping, base64 or hex -- this module emits:

* ``arg_tainted(ArgPath, Label)``
* ``arg_flow(SourceTool, ArgPath, Label)``

Policies can use these facts to block or require approval for data exfiltration
at argument granularity without breaking YOG's pure, stateless C core.

The decoder is deliberately bounded. It handles the transformations an agent
commonly applies when it is trying to slip a value past a string match, but it
is not a general data-loss-prevention engine: encryption, lossy paraphrasing and
arbitrary code transformations remain out of scope (see
``docs/AGENT_SECURITY_REPORT.md``).
"""
from __future__ import annotations

import base64
import binascii
import html
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import unquote, unquote_plus

DEFAULT_ENCODINGS = ("url", "html", "base64", "hex", "unicode-escape")

#: A candidate encoded blob.  Kept deliberately narrow so ordinary prose does
#: not get decoded thousands of times.
_BASE64_RE = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2}){4,}")
_UNICODE_ESCAPE_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}|\\x[0-9a-fA-F]{2})")

_MAX_CANDIDATES = 32
_MAX_CANDIDATE_LEN = 8192
_MAX_DECODE_DEPTH = 2
_MAX_TREE_DEPTH = 32
_MAX_TREE_NODES = 4096


@dataclass(frozen=True)
class TaintedValue:
    value: str
    label: str
    source_tool: str


def _iter_scalar_strings(obj: Any, prefix: str = "input") -> Tuple[List[Tuple[str, str]], bool]:
    out: List[Tuple[str, str]] = []
    truncated = False
    nodes = 0

    def walk(value: Any, path: str, depth: int) -> None:
        nonlocal truncated, nodes
        if depth > _MAX_TREE_DEPTH or nodes >= _MAX_TREE_NODES:
            truncated = True
            return
        nodes += 1
        if isinstance(value, str):
            if value:
                out.append((path, value))
        elif isinstance(value, Mapping):
            for key, item in value.items():
                walk(item, f"{path}.{key}", depth + 1)
                if truncated:
                    break
        elif isinstance(value, (list, tuple)):
            for index, item in enumerate(value):
                walk(item, f"{path}.{index}", depth + 1)
                if truncated:
                    break
        elif value is not None and not isinstance(value, bool):
            out.append((path, str(value)))

    walk(obj, prefix, 0)
    return out, truncated


def _printable(value: bytes) -> Optional[str]:
    """Return ``value`` as text when it is plausible text, else ``None``."""
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    # Reject decoded binary noise.  Allow tabs, newlines and printable Unicode.
    if any(ch < " " and ch not in "\t\r\n" for ch in text):
        return None
    return text


def _base64_decodings(text: str) -> Iterable[str]:
    for match in _BASE64_RE.finditer(text):
        blob = match.group(0)
        if len(blob) > _MAX_CANDIDATE_LEN:
            continue
        padded = blob + "=" * (-len(blob) % 4)
        for decoder in (
            lambda value: base64.b64decode(value, validate=False),
            base64.urlsafe_b64decode,
        ):
            try:
                decoded = decoder(padded)
            except (binascii.Error, ValueError, TypeError):
                continue
            printable = _printable(decoded)
            if printable is not None and printable != text:
                yield printable


def _hex_decodings(text: str) -> Iterable[str]:
    for match in _HEX_RE.finditer(text):
        blob = match.group(0)
        if len(blob) > _MAX_CANDIDATE_LEN:
            continue
        try:
            decoded = bytes.fromhex(blob)
        except ValueError:
            continue
        printable = _printable(decoded)
        if printable is not None and printable != text:
            yield printable


def _unicode_escape_decodings(text: str) -> Iterable[str]:
    if not _UNICODE_ESCAPE_RE.search(text):
        return
    try:
        decoded = json.loads(f'"{text}"')
    except (json.JSONDecodeError, ValueError):
        return
    if isinstance(decoded, str) and decoded != text:
        yield decoded


def _decoded_variants(text: str, encodings: Sequence[str], max_depth: int) -> List[str]:
    """Return bounded decoded forms of ``text``, including nested encodings."""
    seen = {text}
    frontier = [text]
    out: List[str] = []

    for _ in range(max(0, max_depth)):
        next_frontier: List[str] = []
        for candidate in frontier:
            if len(candidate) > _MAX_CANDIDATE_LEN:
                continue
            produced: List[str] = []
            if "url" in encodings:
                produced.append(unquote(candidate))
                produced.append(unquote_plus(candidate))
            if "html" in encodings:
                produced.append(html.unescape(candidate))
            if "unicode-escape" in encodings:
                produced.extend(_unicode_escape_decodings(candidate))
            if "base64" in encodings:
                produced.extend(_base64_decodings(candidate))
            if "hex" in encodings:
                produced.extend(_hex_decodings(candidate))

            for value in produced:
                if value and value not in seen and len(seen) < _MAX_CANDIDATES:
                    seen.add(value)
                    out.append(value)
                    next_frontier.append(value)
            if len(seen) >= _MAX_CANDIDATES:
                break
        frontier = next_frontier
        if not frontier:
            break
    return out


class InfoFlowTracker:
    """Per-agent argument-level taint tracker with bounded decoding."""

    def __init__(self, *, min_token_len: int = 6,
                 encodings: Sequence[str] = DEFAULT_ENCODINGS,
                 decode_depth: int = _MAX_DECODE_DEPTH,
                 max_values: int = 128, max_bytes: int = 1_048_576,
                 max_value_len: int = _MAX_CANDIDATE_LEN):
        self._min_token_len = max(1, int(min_token_len))
        self._encodings = tuple(encodings)
        self._decode_depth = max(0, int(decode_depth))
        self._max_values = max(1, int(max_values))
        self._max_bytes = max(1, int(max_bytes))
        self._max_value_len = max(1, int(max_value_len))
        self._tainted: Dict[str, List[TaintedValue]] = {}
        self._labels: Dict[str, set[str]] = {}
        self._bytes: Dict[str, int] = {}
        self._saturated: Dict[str, bool] = {}

    def _add(self, agent: str, bucket: List[TaintedValue], text: str, *, label: str,
             source_tool: str) -> None:
        if len(text) < self._min_token_len:
            return
        item = TaintedValue(value=text, label=label, source_tool=source_tool)
        if item in bucket:
            return
        size = len(text.encode("utf-8"))
        agent_bytes = self._bytes.get(agent, 0)
        if (len(text) > self._max_value_len or len(bucket) >= self._max_values
                or agent_bytes + size > self._max_bytes):
            self._saturated[agent] = True
            return
        bucket.append(item)
        self._bytes[agent] = agent_bytes + size

    def record_output(self, agent: str, source_tool: str, output: Any, *, label: str = "sensitive") -> None:
        """Register string values from ``output`` under ``label`` for ``agent``.

        Both the literal value and its bounded decoded forms are recorded, so a
        source that returns a base64-encoded secret is still recognized when the
        plaintext appears in a later argument.
        """
        bucket = self._tainted.setdefault(agent, [])
        self._labels.setdefault(agent, set()).add(label)
        values, truncated = _iter_scalar_strings(output, prefix="output")
        if truncated:
            self._saturated[agent] = True
        for _, text in values:
            self._add(agent, bucket, text, label=label, source_tool=source_tool)
            for variant in _decoded_variants(text, self._encodings, self._decode_depth):
                self._add(agent, bucket, variant, label=label, source_tool=source_tool)

    def clear(self, agent: Optional[str] = None) -> None:
        if agent is None:
            self._tainted.clear()
            self._labels.clear()
            self._bytes.clear()
            self._saturated.clear()
        else:
            self._tainted.pop(agent, None)
            self._labels.pop(agent, None)
            self._bytes.pop(agent, None)
            self._saturated.pop(agent, None)

    def tainted_values(self, agent: str) -> List[TaintedValue]:
        return list(self._tainted.get(agent, ()))

    def labels(self, agent: str) -> set[str]:
        return set(self._labels.get(agent, ()))

    def is_saturated(self, agent: str) -> bool:
        return self._saturated.get(agent, False)

    def _argument_matches(self, arg_text: str, entry: TaintedValue) -> bool:
        if entry.value in arg_text:
            return True
        for variant in _decoded_variants(arg_text, self._encodings, self._decode_depth):
            if entry.value in variant:
                return True
        return False

    def inspect_arguments(self, agent: str, arguments: Mapping[str, Any]) -> List[dict]:
        """Return ``arg_tainted`` and ``arg_flow`` facts for any tainted argument."""
        entries = self._tainted.get(agent)
        if not entries:
            return []

        arguments_list, truncated = _iter_scalar_strings(arguments, prefix="input")
        if truncated:
            self._saturated[agent] = True

        facts: List[dict] = []
        seen_tainted = set()
        seen_flow = set()

        for arg_path, arg_text in arguments_list:
            for entry in entries:
                if not self._argument_matches(arg_text, entry):
                    continue
                tk = (arg_path, entry.label)
                if tk not in seen_tainted:
                    seen_tainted.add(tk)
                    facts.append({"predicate": "arg_tainted", "args": [arg_path, entry.label]})
                fk = (entry.source_tool, arg_path, entry.label)
                if fk not in seen_flow:
                    seen_flow.add(fk)
                    facts.append({
                        "predicate": "arg_flow",
                        "args": [entry.source_tool, arg_path, entry.label],
                    })
        return facts
