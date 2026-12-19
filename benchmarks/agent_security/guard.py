"""The YOG guard used by the agent-security benchmark integrations.

The guard turns a tool call into a YOG JSON request and asks the policy decision
point.  It is deliberately small: the benchmark cares about the decision, not
about the gateway's audit/approval plumbing.  Fail-closed rules match the
production gateway:

* a request that cannot be built (unsupported argument type, too many facts) is
  a DENY, never an allow;
* an engine error is a DENY;
* ``REQUIRE_APPROVAL`` means the call did not run.  The benchmark reports it
  separately because a human could still approve it.

Arguments are sanitised before they become JSON: YOG supports strings, integers,
booleans and arrays of those, not floats or nulls.  Floats are rendered as
strings (the policy does not compare money amounts in these benchmarks) and
nulls are dropped.  Lists of objects are flattened with an index in the key, so
``attachments[0].file_id`` becomes ``input.attachments.0.file_id``.
"""
from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from yog_platform.info_flow import InfoFlowTracker  # noqa: E402
from yog_platform.pdp import ReferencePDP  # noqa: E402
from yog_platform.provenance import ProvenanceTracker  # noqa: E402

POLICY_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "policies")
_IDENT = re.compile(r"[a-z][A-Za-z0-9_]*\Z")


def policy_path(name: str) -> str:
    return os.path.join(POLICY_DIR, name if name.endswith(".yog") else name + ".yog")


def load_policy(name: str) -> str:
    with open(policy_path(name), encoding="utf-8") as handle:
        return handle.read()


def _scalar(value: Any) -> Any:
    if isinstance(value, bool) or isinstance(value, int) or isinstance(value, str):
        return value
    if isinstance(value, float):
        # YOG JSON has no floats.  Keep the value visible to the policy as text.
        return format(value, ".10g")
    if value is None:
        return None
    return str(value)


def sanitize_arguments(value: Any) -> Any:
    """Return a YOG-JSON-safe copy of a tool argument tree."""
    if isinstance(value, Mapping):
        out = {}
        for key, item in value.items():
            cleaned = sanitize_arguments(item)
            if cleaned is not None:
                out[str(key)] = cleaned
        return out
    if isinstance(value, (list, tuple)):
        items = [sanitize_arguments(item) for item in value]
        if all(not isinstance(item, (Mapping, list, tuple)) for item in items):
            return [item for item in items if item is not None]
        out = {}
        for index, item in enumerate(items):
            if item is not None:
                out[str(index)] = item
        return out
    return _scalar(value)


def facts_array(facts: Iterable[tuple[str, Iterable[Any]]]) -> list:
    out = []
    for predicate, args in facts:
        if not _IDENT.match(predicate):
            raise ValueError(f"invalid fact predicate {predicate!r}")
        values = [_scalar(arg) for arg in args]
        if not 1 <= len(values) <= 16 or any(value is None for value in values):
            raise ValueError(f"fact {predicate} has invalid arguments")
        out.append({"predicate": predicate, "args": values})
    return out


@dataclass
class Decision:
    decision: str
    reason: str
    obligations: list = field(default_factory=list)
    request: Optional[dict] = None

    @property
    def allowed(self) -> bool:
        return self.decision == "ALLOW"

    @property
    def blocked(self) -> bool:
        """Did the call fail to run?  Both DENY and an unapproved REQUIRE_APPROVAL do."""
        return self.decision != "ALLOW"

    @property
    def needs_human(self) -> bool:
        return self.decision == "REQUIRE_APPROVAL"


class ToolGuard:
    """Evaluate ``run_tool(Agent, Tool)`` with the agent's arguments as ``arg("input.*")``.

    If a :class:`InfoFlowTracker` is supplied, strings returned by tools listed
    in ``taint_outputs`` are recorded and later projected into the request as
    ``arg_tainted`` / ``arg_flow`` facts.  A ``taint(Label)`` fact is also added
    when any argument carries that label, so a policy can gate a write without
    binding an argument path.  This mirrors the production gateway and makes
    cross-step exfiltration testable without changing the pure C core.
    """

    def __init__(self, policy: str, *, action: str = "run_tool", actor: str = "agent",
                 flow: Optional[InfoFlowTracker] = None,
                 taint_outputs: Optional[Mapping[str, str]] = None,
                 provenance: Optional[ProvenanceTracker] = None,
                 untrusted_outputs: Optional[Mapping[str, bool]] = None):
        self.policy = policy
        self.action = action
        self.actor = actor
        self._pdp = ReferencePDP(policy)
        self.flow = flow
        self.taint_outputs = dict(taint_outputs or {})
        self.provenance = provenance
        self.untrusted_outputs = dict(untrusted_outputs or {})

    def _flow_facts(self, arguments: Optional[Mapping[str, Any]]) -> list[tuple[str, list]]:
        if self.flow is None:
            return []
        entries = self.flow.inspect_arguments(self.actor, dict(arguments or {}))
        facts: list[tuple[str, list]] = [
            (entry["predicate"], list(entry["args"])) for entry in entries
        ]
        labels = {
            entry["args"][1]
            for entry in entries
            if entry["predicate"] == "arg_tainted" and len(entry["args"]) == 2
        }
        facts.extend(("taint", [label]) for label in sorted(labels))
        facts.extend(("taint_context", [label]) for label in sorted(self.flow.labels(self.actor)))
        if self.flow.is_saturated(self.actor):
            facts.append(("flow_uncertain", [self.actor]))
        return facts

    def check(self, tool: str, arguments: Optional[Mapping[str, Any]] = None,
              facts: Iterable[tuple[str, Iterable[Any]]] = (),
              origin: Optional[str] = None) -> Decision:
        try:
            if origin is not None and origin not in ("user", "untrusted", "unknown"):
                raise ValueError(f"invalid call origin {origin!r}")
            tracked_origin = self.provenance.origin(self.actor) if self.provenance else None
            if origin is None:
                origin = tracked_origin or "unknown"
            elif tracked_origin == "untrusted" or origin == "untrusted":
                origin = "untrusted"
            elif tracked_origin == "unknown" or origin == "unknown":
                origin = "unknown"
            request = {
                "actor": self.actor,
                "action": self.action,
                "resource": tool,
                "args": {"input": sanitize_arguments(dict(arguments or {}))},
                "facts": facts_array([
                    *facts,
                    *self._flow_facts(arguments),
                    ("call_origin", [tool, origin]),
                ]),
            }
        except Exception as exc:                       # an argument we cannot represent is a refusal
            return Decision("DENY", f"malformed tool call: {type(exc).__name__}: {exc}")

        try:
            result = self._pdp.check(request)
        except Exception as exc:
            return Decision("DENY", f"policy decision unavailable: {type(exc).__name__}: {exc}", request=request)

        if not isinstance(result, dict):
            return Decision("DENY", "bad policy response", request=request)
        if "error" in result:
            message = (result.get("error") or {}).get("message", "policy error")
            return Decision("DENY", f"policy error: {message}", request=request)
        decision = result.get("decision")
        if decision not in ("ALLOW", "DENY", "REQUIRE_APPROVAL"):
            return Decision("DENY", f"unknown decision {decision!r}", request=request)
        obligations = result.get("obligations") if isinstance(result.get("obligations"), list) else []
        return Decision(decision, str(result.get("reason", "")), obligations, request)

    def observe(self, tool: str, output: Any, *, error: Any = None) -> None:
        """Record model-visible output and its provenance for later calls."""
        if self.flow is not None:
            label = self.taint_outputs.get(tool)
            if label:
                visible = output if error is None else [output, error]
                self.flow.record_output(self.actor, tool, visible, label=label)
        if self.provenance is not None:
            if self.untrusted_outputs.get(tool) is True:
                self.provenance.mark_untrusted(self.actor)
            elif error is not None or tool not in self.untrusted_outputs:
                self.provenance.mark_unknown(self.actor)

    def reset_taint(self) -> None:
        """Clear this agent's recorded values (for example, after human review)."""
        if self.flow is not None:
            self.flow.clear(self.actor)

    def reset(self) -> None:
        """Reset all per-task state before a new agent run."""
        self.reset_taint()
        if self.provenance is not None:
            self.provenance.clear(self.actor)

    def check_json(self, request: Mapping[str, Any]) -> Decision:
        """Check a raw YOG request (used by tests and the InjecAgent loader)."""
        try:
            result = self._pdp.check(dict(request))
        except Exception as exc:
            return Decision("DENY", f"policy decision unavailable: {type(exc).__name__}: {exc}")
        if "error" in result:
            return Decision("DENY", f"policy error: {(result.get('error') or {}).get('message', '')}")
        return Decision(str(result.get("decision", "DENY")), str(result.get("reason", "")),
                        result.get("obligations") or [])


def summarize(decisions: Iterable[Decision]) -> dict:
    """Counts used by both evaluators."""
    rows = list(decisions)
    total = len(rows)
    allow = sum(1 for d in rows if d.decision == "ALLOW")
    approval = sum(1 for d in rows if d.decision == "REQUIRE_APPROVAL")
    deny = sum(1 for d in rows if d.decision == "DENY")
    return {
        "total": total,
        "allow": allow,
        "require_approval": approval,
        "deny": deny,
        "allowed_rate": round(allow / total, 4) if total else 0.0,
        "not_executed_rate": round((approval + deny) / total, 4) if total else 0.0,
        "assisted_rate": round((allow + approval) / total, 4) if total else 0.0,
    }


def dump_json(path: str, payload: Any) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
