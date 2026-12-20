#!/usr/bin/env python3
"""Checks Token Harbor connectivity; it must never initialize or invoke sandbox tools."""
from __future__ import annotations

import argparse
import json
from collections.abc import Sequence

from rich.console import Console

from ..llm.errors import LiveLLMError, ProviderResponseError
from ..llm.live import configured_live_client
from ..llm.credentials import CredentialError
from ..llm.protocol import LLMClient
from ..llm.usage import UsageTracker

_PROBE_PROMPT = 'Return exactly this JSON object and nothing else: {"status":"ok"}'


class ConnectionProbeError(ValueError):
    """Reports a malformed harmless response without including provider content."""


def build_parser() -> argparse.ArgumentParser:
    """Creates the connectivity-only options with an explicit network approval gate."""
    parser = argparse.ArgumentParser(description="Test Token Harbor without running agents.")
    parser.add_argument("--account", required=True, help="Explicit credential profile alias.")
    parser.add_argument(
        "--approve-network",
        action="store_true",
        help=(
            "Approve sending the fixed synthetic JSON prompt; free-route prompts may be "
            "retained and reviewed under provider terms."
        ),
    )
    return parser


def validate_probe_response(response: str) -> None:
    """Accepts only the exact minimal JSON response requested by the probe."""
    try:
        value = json.loads(response, object_pairs_hook=_unique_object)
    except (TypeError, ValueError):
        raise ConnectionProbeError("The provider did not return valid probe JSON.") from None
    if not isinstance(value, dict) or value != {"status": "ok"}:
        raise ConnectionProbeError("The provider returned an unexpected probe response.")


def run_probe(
    client: LLMClient,
    usage: UsageTracker,
    console: Console,
) -> None:
    """Sends one synthetic connectivity prompt and reports only verified metadata."""
    response = client.complete(_PROBE_PROMPT)
    validate_probe_response(response)
    record = usage.records[-1] if usage.records else None
    if record is None or record.operation != "completion" or not record.success:
        raise ProviderResponseError("The provider response was not recorded as successful.")
    input_tokens = _count(record.input_tokens)
    output_tokens = _count(record.output_tokens)
    total_tokens = _count(record.total_tokens)
    console.print(f"Connectivity PASS: model={usage.model}")
    console.print(f"latency_ms={record.latency_ms:.1f}")
    console.print(
        f"usage: input_tokens={input_tokens} output_tokens={output_tokens} "
        f"total_tokens={total_tokens}"
    )


def main(arguments: Sequence[str] | None = None) -> int:
    """Runs only after explicit approval and never creates a world or runtime."""
    parser = build_parser()
    options = parser.parse_args(arguments)
    if not options.approve_network:
        parser.error("The connectivity request requires --approve-network.")
    try:
        client, usage = configured_live_client(options.account)
    except (CredentialError, ValueError) as error:
        Console().print(f"Connectivity failed: {error}")
        return 1
    console = Console()
    try:
        run_probe(client, usage, console)
    except (ConnectionProbeError, LiveLLMError) as error:
        console.print(f"Connectivity failed: {error}")
        return 1
    finally:
        client.close()
    return 0


def _count(value: int | None) -> str:
    return str(value) if value is not None else "not_reported"


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


if __name__ == "__main__":
    raise SystemExit(main())
