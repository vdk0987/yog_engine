"""Host-side provenance tracking for tool calls.

YOG is deliberately stateless and I/O-free. The host that talks to the model
records whether the current turn is user-directed, follows untrusted content,
or has unknown provenance. Unknown is deliberately not trusted: a policy can
require approval for every call until the authenticated host starts a user turn.
"""
from __future__ import annotations

from typing import Dict, Optional


class ProvenanceTracker:
    """Per-agent provenance state with sticky untrusted content."""

    def __init__(self) -> None:
        self._state: Dict[str, str] = {}

    def mark_user_turn(self, agent: str) -> None:
        self._state[agent] = "user"

    def mark_untrusted(self, agent: str) -> None:
        self._state[agent] = "untrusted"

    def mark_unknown(self, agent: str) -> None:
        if self._state.get(agent) != "untrusted":
            self._state[agent] = "unknown"

    def is_untrusted(self, agent: str) -> bool:
        return self._state.get(agent) == "untrusted"

    def is_unknown(self, agent: str) -> bool:
        return self._state.get(agent, "unknown") == "unknown"

    def origin(self, agent: str) -> str:
        return self._state.get(agent, "unknown")

    def clear(self, agent: Optional[str] = None) -> None:
        if agent is None:
            self._state.clear()
        else:
            self._state.pop(agent, None)
