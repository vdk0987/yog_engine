#!/usr/bin/env python3
"""Records safe model actions for replay; it must never persist prompts or credentials."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, TextIO

from ..event_codec import redact_text
from .protocol import LLMClient

_SCHEMA_VERSION = 1
_MAX_ENTRY_LENGTH = 1_000_000
_REQUEST_HASH = re.compile(r"[0-9a-f]{64}\Z")
_PYTEST_DURATION = re.compile(r"\bin\s+\d+(?:\.\d+)?s\b")
_COMMIT_RESULT = re.compile(r"(?<=Untrusted tool result: )[0-9a-f]{40}\b")
DEFAULT_CASSETTE = Path(__file__).resolve().parents[1] / "cassettes" / "recorded_live_run.jsonl"


class CassetteError(ValueError):
    """Reports invalid, missing, or unsafe cassette data without echoing it."""


class ClosableLLMClient(LLMClient, Protocol):
    """Adds explicit cleanup for a network-backed client."""

    def close(self) -> None:
        """Releases the wrapped client's resources."""
        ...


@dataclass(frozen=True)
class CassetteEntry:
    """Stores one model response without retaining its prompt or credentials."""

    request_hash: str
    model: str
    temperature: float
    response: str


class CassetteRecorder:
    """Collects validated actions and writes one cassette after a completed run."""

    def __init__(
        self,
        client: ClosableLLMClient,
        path: Path,
        model: str,
        temperature: float = 0.0,
    ) -> None:
        """Creates an in-memory recorder bound to one model configuration."""
        _validate_configuration(model, temperature)
        self._client = client
        self._path = path
        self._model = model
        self._temperature = float(temperature)
        self._entries: list[CassetteEntry] = []

    def complete(self, prompt: str) -> str:
        """Returns one model response and retains it only if safe for replay."""
        response = self._client.complete(prompt)
        _validate_response_safety(response)
        self._entries.append(_entry(prompt, response, self._model, self._temperature))
        return response

    def finish(self) -> None:
        """Atomically writes the completed run's response-only cassette."""
        if not self._entries:
            raise CassetteError("No valid model actions are available to record.")
        self._write_entries()

    def close(self) -> None:
        """Closes the wrapped provider client without saving an incomplete run."""
        self._client.close()

    def _write_entries(self) -> None:
        content = "\n".join(_serialize_entry(entry) for entry in self._entries) + "\n"
        temporary = self._path.with_suffix(self._path.suffix + ".tmp")
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            temporary.write_text(content, encoding="utf-8", newline="\n")
            temporary.replace(self._path)
        except OSError:
            _remove_temporary(temporary)
            raise CassetteError("The completed model responses could not be recorded.") from None


class CassetteReplay(LLMClient):
    """Returns responses from disk only; it has no network client or fallback."""

    def __init__(
        self,
        path: Path = DEFAULT_CASSETTE,
        model: str = "deepseek-v4.1-flash:free",
        temperature: float = 0.0,
    ) -> None:
        """Loads and validates a response-only JSONL cassette."""
        _validate_configuration(model, temperature)
        self._model = model
        self._temperature = float(temperature)
        self._responses = _load_responses(path)

    def complete(self, prompt: str) -> str:
        """Returns the next exact request match or fails without network access."""
        key = _request_hash(prompt, self._model, self._temperature)
        responses = self._responses.get(key)
        if not responses:
            raise CassetteError("No recorded response matches this model request.")
        return responses.pop(0)

    def assert_consumed(self) -> None:
        """Rejects a replay that ended before using every recorded response."""
        remaining = sum(len(responses) for responses in self._responses.values())
        if remaining:
            raise CassetteError(f"Replay ended with {remaining} unused cassette entries.")


def _validate_configuration(model: str, temperature: float) -> None:
    if not isinstance(model, str) or not model or model != model.strip():
        raise CassetteError("Cassette model configuration is malformed.")
    if isinstance(temperature, bool):
        raise CassetteError("Cassette model configuration is malformed.")
    if not isinstance(temperature, (int, float)) or not 0 <= temperature <= 2:
        raise CassetteError("Cassette model configuration is malformed.")


def _validate_response_safety(response: str) -> None:
    if not isinstance(response, str) or len(response) > _MAX_ENTRY_LENGTH:
        raise CassetteError("The model response is not safe to record.")
    if redact_text(response) != response:
        raise CassetteError("A credential-like value prevented cassette recording.")


def _entry(prompt: str, response: str, model: str, temperature: float) -> CassetteEntry:
    return CassetteEntry(
        _request_hash(prompt, model, temperature),
        model,
        float(temperature),
        response,
    )


def _request_hash(prompt: str, model: str, temperature: float) -> str:
    stable_prompt = _PYTEST_DURATION.sub("in <duration>s", prompt)
    stable_prompt = _COMMIT_RESULT.sub("<commit-sha>", stable_prompt)
    request = json.dumps(
        {
            "model": model,
            "temperature": temperature,
            "prompt": stable_prompt,
            "schema_version": _SCHEMA_VERSION,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(request.encode("utf-8")).hexdigest()


def _serialize_entry(entry: CassetteEntry) -> str:
    return json.dumps(
        {
            "schema_version": _SCHEMA_VERSION,
            "request_hash": entry.request_hash,
            "model": entry.model,
            "temperature": entry.temperature,
            "response": entry.response,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )


def _load_responses(path: Path) -> dict[str, list[str]]:
    try:
        with path.open(encoding="utf-8") as handle:
            return _read_responses(handle)
    except OSError:
        raise CassetteError("The cassette file is missing or unreadable.") from None


def _read_responses(handle: TextIO) -> dict[str, list[str]]:
    responses: dict[str, list[str]] = {}
    try:
        for line in handle:
            if len(line) > _MAX_ENTRY_LENGTH:
                raise CassetteError("The cassette contains an oversized entry.")
            entry = _parse_entry(line)
            responses.setdefault(entry.request_hash, []).append(entry.response)
    except (TypeError, UnicodeError):
        raise CassetteError("The cassette file is malformed.") from None
    if not responses:
        raise CassetteError("The cassette contains no model responses.")
    return responses


def _parse_entry(line: str) -> CassetteEntry:
    try:
        value = json.loads(line, object_pairs_hook=_unique_object)
    except (ValueError, TypeError):
        raise CassetteError("The cassette contains malformed JSON.") from None
    if not isinstance(value, dict) or set(value) != {
        "schema_version", "request_hash", "model", "temperature", "response",
    }:
        raise CassetteError("The cassette entry has an unsupported shape.")
    schema = _require_integer(value, "schema_version")
    if schema != _SCHEMA_VERSION:
        raise CassetteError("The cassette entry has an unsupported version.")
    request_hash = _require_text(value, "request_hash")
    model = _require_text(value, "model")
    response = _require_text(value, "response")
    temperature = _require_temperature(value.get("temperature"))
    if _REQUEST_HASH.fullmatch(request_hash) is None:
        raise CassetteError("The cassette entry has an invalid request hash.")
    _validate_configuration(model, temperature)
    _validate_response_safety(response)
    return CassetteEntry(request_hash, model, temperature, response)


def _require_integer(value: dict[str, object], key: str) -> int:
    field_value = value.get(key)
    if type(field_value) is not int:
        raise CassetteError("The cassette entry has invalid field values.")
    return field_value


def _require_text(value: dict[str, object], key: str) -> str:
    field_value = value.get(key)
    if not isinstance(field_value, str):
        raise CassetteError("The cassette entry has invalid field values.")
    return field_value


def _require_temperature(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CassetteError("The cassette entry has invalid field values.")
    return float(value)


def _remove_temporary(path: Path) -> None:
    path.unlink(missing_ok=True)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result
