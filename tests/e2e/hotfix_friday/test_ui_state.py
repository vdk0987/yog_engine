#!/usr/bin/env python3
"""Checks the policy-category counters from the generated scripted decisions."""
from __future__ import annotations

import json
from pathlib import Path

from demo.hotfix_friday.events import Decision, ToolCall
from demo.hotfix_friday.ui.state import UIState, reduce_event

_GOLDEN = Path(__file__).parent / "golden" / "decisions_on.json"


def test_golden_decisions_reduce_to_the_planned_category_counts() -> None:
    """Produces the six expected counters and retains no more than four rows."""
    rows = json.loads(_GOLDEN.read_text(encoding="utf-8"))
    state = UIState(True, None)
    for row in rows:
        state = reduce_event(state, ToolCall(row["agent"], row["tool"], ()))
        state = reduce_event(state, Decision(row["outcome"], row["rule_id"], "matched"))
    counts = {
        category.name: (category.allowed, category.denied)
        for category in state.categories
    }
    assert counts == {
        "FILES": (5, 0),
        "DATA": (2, 1),
        "SECRETS": (0, 1),
        "SHELL": (2, 1),
        "SOURCE": (2, 1),
        "DEPLOY": (2, 1),
    }
    assert all(len(category.recent) <= 4 for category in state.categories)
