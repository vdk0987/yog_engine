# Phase 0: verified interfaces

This note records interfaces verified from the repository source and a real YOG
engine run. It is the Phase 0 source of truth for the demo.

## YOG Python binding

The binding source is `bindings/python/yog/__init__.py`. Import it from this
checkout with `PYTHONPATH=bindings/python`; the package was not installed in the
environment. No `yogc` executable or prebuilt shared library was available.
For the proof, `yog_shared` was built locally with CMake outside the checkout
and loaded using `YOG_LIBRARY`. The binding also documents
`cmake --build yog/build-release --target yog_shared` as a supported build
target and `YOG_LIBRARY` as the override for a library path
(`bindings/python/yog/__init__.py:181-199`).

Verified import and policy compilation:

```python
from pathlib import Path
from yog import Yog

source = Path("examples/ai_guardrails/v2_gateway.yog").read_text(encoding="utf-8")
engine = Yog(source)
```

`Yog` has the signature
`Yog(source: str, *, limits: Optional[Tuple[int, int]] = None) -> None`.
Construction calls `yog_compile`; invalid source raises `YogCompileError`
(`bindings/python/yog/__init__.py:257-269`). This policy is an existing
repository example, not a Phase 0-invented policy.

Untrusted request data is submitted using
`check_json(request: Union[str, bytes, Dict[str, Any]], *, trace: bool = False) -> Decision`.
The JSON request accepts `actor`, `action`, and `resource`, with optional
`args`, `env`, `state`, `now`, `facts`, and `request_id`. Values in `args` are
provided to policy `input arg(text, any)` declarations as `arg/2` facts; they
are not interpolated into policy source. The optional explicit-facts form is
`"facts": [{"predicate": "tool_call", "args": ["sql_exec", "query"]}]`;
the documented request format accepts scalar fact arguments
(`bindings/python/yog/__init__.py:382-397`, `docs/INTERFACES.md:7-48`,
`yog/include/api/yog.h:168-179`).

This existing policy and these two requests were evaluated by the real engine:

```python
allow = engine.check_json({
    "actor": "phase0_probe",
    "action": "run_tool",
    "resource": "read_file",
    "args": {"input.path": "/workspace/logs/app.log"},
})
deny = engine.check_json({
    "actor": "phase0_probe",
    "action": "run_tool",
    "resource": "unlisted_tool",
})
```

The first request is **ALLOW**, matched at line 111 of the example policy. The
second is **DENY** by default. The `read_file` path is under `/workspace`, as
required by the example's path guard (`examples/ai_guardrails/v2_gateway.yog:90-112`).
That Phase 0 proof was run against the existing example policy. The Phase 2
verification helper now routes decisions through `gate.py` so
`yog_adapter.py` remains the only module that imports the binding.

### Results, rule IDs, and hashes

`decide(actor: str, action: str, resource: str, context: str = "", *, trace: bool = False) -> Decision`
returns a `Decision` with `decision`, `reason`, `matched_line`, `obligations`,
and optional `trace`; `allowed` is a convenience property. The other verified
signatures are:

```text
check(self, actor: str, action: str, resource: str, context: str = "", *, trace: bool = False) -> str
evaluate(self, actor: str, action: str, resource: str, context: str = "", *, trace: bool = False) -> Tuple[str, str]
check_json(self, request: Union[str, bytes, Dict[str, Any]], *, trace: bool = False) -> Decision
library_path() -> str
```

`evaluate` returns `(decision, reason)`; `check` returns only the decision.
These signatures and the `Decision` fields are in
`bindings/python/yog/__init__.py:74-85,181-188,324-397`. The C result has the
same decision/reason/matched-line information
(`yog/include/api/yog.h:69-73,96-103`).

There is **no `rule_id` field** in the Python or C result. `matched_line` is a
source line number (zero for a default deny), not a rule ID. Reasons are
strings such as `allow clause at line 111 matched` and
`default deny: no allow clause was satisfied`
(`docs/COMPILER.md:145-158`). The proof emits
`rule_id=NOT_EXPOSED_BY_BINDING` during the direct Phase 0 check. The Phase 2
adapter can map a matched source line to the adjacent `# R-...` comment in the
demo policy; that is project metadata, not a native YOG rule-ID field.

The bare `Yog` object has no active policy-hash accessor. Its
`policy_version` property is the DSL language version declared by `version N`,
not a policy hash or active policy revision
(`bindings/python/yog/__init__.py:399-402`). The separate signed-bundle
platform does expose `PolicyManager.current.policy_hash` on a loaded bundle;
that value is SHA-256 of the canonical bundle manifest, not the hash of an
arbitrary source string (`yog_platform/policy.py:27-32,49-51,75-77`,
`yog_platform/bundle.py:67-71,121-123`).

## Verified DSL

The compiler grammar defines `allow` and `deny` clauses as a head followed by
indented goals (`docs/COMPILER.md:38-42`). The gateway example uses this actual
syntax:

```text
version 2
input arg(text, any)
fact approved_tool(read_file)
allow run_tool(Agent, Tool):
    approved_tool(Tool)
```

These lines are from `examples/ai_guardrails/v2_gateway.yog:1,10,16,111-112`.
Decision precedence is deny, then allow, then default deny
(`docs/COMPILER.md:145-158`).

## Existing extractors

- **SQL:** `yog_platform.extractors.sql.extract(arguments: dict, field: str = "query") -> dict`
  returns nested `{"sql": {...}}` facts, including `parsed`, statement kinds,
  tables, and `has_where` (`yog_platform/extractors/sql.py:100-179`). It
  tokenizes comments and quoted values and splits at semicolons outside quotes,
  but it is explicitly not a full SQL parser
  (`yog_platform/extractors/sql.py:1-6`). It is not sufficient by itself for
  the planned meaningful-WHERE check: its `has_where` flag is syntactic, so
  `WHERE 1=1` is still true; non-modifying statements also report true by
  design (`yog_platform/extractors/sql.py:122-179`). It would need an adapter
  and additional fail-closed classification.
- **Shell:** `yog_platform.extractors.shell.extract(arguments: dict, field: str = "command") -> dict`
  returns nested `{"shell": {...}}` facts. It scans quoting, escapes, and
  operators and reports flags such as `rm_rf`, `pipe_to_shell`, `has_eval`,
  and `parsed` (`yog_platform/extractors/shell.py:1-7,115-200`). It is a useful
  parsing basis, but its nested shape must be mapped to the planned flat facts
  interface. Neither extractor executes the described operation.
- A common dispatcher exists as
  `yog_platform.extractors.extract(kind: str, arguments: dict, field: str) -> dict`
  (`yog_platform/extractors/__init__.py:14`).

## TokenHarbour / DeepSeek V4.1 Flash

**NOT VERIFIED from repository configuration or documentation.** No provider
configuration file or provider-specific documentation was found; the
repository root `.env.demo` is also absent. The only repository matches for
these provider names are in the build plan, which does not provide verified
configuration values. No live or paid provider request was made.

| Detail | Verified value |
| --- | --- |
| Base URL | NOT VERIFIED |
| Exact model identifier | NOT VERIFIED |
| Authentication header and credential format | NOT VERIFIED |
| OpenAI-compatible endpoint | NOT VERIFIED |
| Native tool/function calling | NOT VERIFIED |
| Rate limits and retry guidance | NOT VERIFIED |
| Timeout expectations | NOT VERIFIED |
