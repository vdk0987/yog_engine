# Claims Verification — 2026-12-07

**Task:** B2-1 — turn the six behavioural claims in the README into rerunnable
evidence, with a verdict for each.
**Commit verified:** `1e06b15` (`main`) for the existing suites; the four new
replay tests were run on `docs/b3-1-ci-verification` at `6c7f451`, which PR #40
carries.
**Branch used:** `docs/b2-1-claims-evidence`.
**Result: partial.** Five claims are verified, each with its limits named. The
sixth — originally "injection-proof requests" — is **Partial**: the
mechanism is verified, but the wording promised more than the parser can
guarantee. The README bullet has been rewritten to "structured requests resist
fact-forging", and the limitation is stated below. Nothing here is a claim of
production readiness, and no claim is supported only by marketing copy.

The sections below state exactly what was run, what came back, and what the
evidence does **not** cover.

## Scope

The README's "The decision contract" section makes six claims:

1. **Precedence** — `DENY > REQUIRE_APPROVAL > ALLOW > default deny`.
2. **Obligations are data** — only from the winning kind of clause, in clause
   order, de-duplicated; a `DENY` carries none; the caller must perform every
   obligation or refuse the call.
3. **Fail closed** — any evaluation error, type error, limit violation or
   malformed request is an error that callers treat as `DENY`.
4. **Structured requests resist fact-forging** — a JSON request is flattened
   into typed facts by a strict C parser; values never pass through policy
   text, and duplicate keys, unknown fields and forged top-level fields are
   rejected.
5. **Deterministic for the same policy, state version and inputs** — the engine
   never reads a clock, a file or the network; time and state arrive in the
   request, so decisions replay when the policy, state and inputs are unchanged.
6. **Declarative** — no I/O, no native calls, no recursion; built-ins include a
   linear-time regular-expression matcher with no backtracking.

Verdicts use four labels: **Verified** (the claim is checked directly and
passes), **Verified with limits** (passes on the tested surfaces, with the
limitation named), **Partial** (the mechanism is verified, but the claim as
originally worded promises more than the mechanism provides and had to be
narrowed), and **External** (cannot be established from the repository).

## Summary

| # | Claim | Verdict | Primary evidence |
| --- | --- | --- | --- |
| 1 | Precedence and default deny | **Verified** | `test_v2` precedence lattice; `test_laws` precedence/monotonicity; conformance default-deny cases |
| 2 | Obligations are data | **Verified** | `test_v2` order/dedup/DENY; `test_laws` winning-kind property; gateway obligation tests |
| 3 | Fail closed | **Verified with limits** | `test_security` limits; `test_builtin` invalid regex; red-team fault and bypass suites |
| 4 | Structured requests resist fact-forging | **Partial** | `test_json` strict parsing and duplicate-key rejection; red-team argument/actor/state smuggling; fact-order permutations; sidecar body checks |
| 5 | Deterministic for the same policy, state version and inputs | **Verified** (behavioural) | `test_laws` determinism; replay test 200× + 5 restarts; fact-order permutations; cross-platform decision digest; differential equality; static I/O scan |
| 6 | Declarative, no recursion, linear regex | **Verified with limits** | `test_sema` C5; Thompson-NFA source; `test_builtin` hostile patterns; static I/O/native-call scan |

## Environment

| Item | Value |
| --- | --- |
| OS | Windows 11 (win32) |
| Python | 3.14.7 |
| CMake | 4.4.4 |
| Compiler | MSVC (Visual Studio 2022, Debug) |
| Engine | `yog/build/Debug/yogc.exe` (`yogc 0.2.0-alpha.1`) |

> The local engine binary was built before the `1.0.0` version bump. The bump
> changes version strings only; no engine behaviour differs. Version-string
> consistency is covered by PR #40's CI matrix and `tests/test_versions.py`.

## Build and run everything

```sh
# engine
cmake -S yog -B yog/build -DCMAKE_BUILD_TYPE=Debug
cmake --build yog/build --parallel

# C unit/security tests (Windows: run each executable; Linux/macOS: ctest)
yog/build/Debug/test_v2.exe
yog/build/Debug/test_json.exe
yog/build/Debug/test_builtin.exe
yog/build/Debug/test_sema.exe
yog/build/Debug/test_security.exe

# Python suites against the real engine
export YOGC="$PWD/yog/build/Debug/yogc.exe"      # PowerShell: $env:YOGC = (Resolve-Path 'yog\build\Debug\yogc.exe').Path
python -m pytest tests/platform/test_laws.py -q
python -m pytest tests/platform/test_gateway.py -q
python -m pytest tests/platform/test_decision_replay.py -q
python -m pytest tests/security/red_team -q

# exhaustive and differential checks
python yog/tests/conformance/run_conformance.py --yogc "$YOGC"
python yog/tests/differential/diff_small_models.py --yogc "$YOGC"
```

`tests/platform/test_decision_replay.py` is added by PR #40 (B3-1). It skips
cleanly when no `yogc` is available. Everything else runs on `main` at
`1e06b15`.

---

## 1. Precedence: `DENY > REQUIRE_APPROVAL > ALLOW > default deny`

**Claim.** An explicit deny wins over approval, approval wins over allow, and an
unknown action is denied.

**Evidence.**

- `yog/tests/api/test_v2.c::test_precedence_lattice` — the decision lattice on
  the C engine, including the default-deny row.
- `tests/platform/test_laws.py::test_require_approval_never_beats_a_matching_deny_and_always_beats_allow`
  — 80 generated policy/request spaces.
- `tests/platform/test_laws.py::test_adding_a_deny_clause_never_makes_a_decision_more_permissive`
  and `..._adding_an_allow_clause_never_makes_a_decision_less_permissive` — 80
  seeds each; deny is monotone downward, allow is monotone upward.
- `tests/platform/test_laws.py::test_clause_order_never_changes_the_decision_or_the_obligation_set`
  — 60 seeds; clause order cannot change precedence.
- `yog/tests/conformance/cases.json` — 25+ `"reason_contains": "default deny"`
  cases, plus approval and deny precedence cases.
- `yog/tests/vm/test_vm.c` asserts the exact default-deny reason.

**Observed.**

```
test_v2: PASS: test_v2 (133 checks)
all 38 authorization, 21 query and 10 compile cases passed
542 passed  (tests/platform/test_laws.py)
```

**Limits.** The algebraic laws are checked over generated finite spaces, not
proved. The C engine is tied to the reference by the differential suites
(39,384 exhaustive small-model comparisons and 2,393 curated/random comparisons
on `main`). There is no machine-checked proof; see `docs/SPEC.md` Appendix A.

## 2. Obligations are data

**Claim.** Obligations come only from the winning kind of clause, in clause
order, de-duplicated; a `DENY` carries none; the enforcement point must perform
every obligation or refuse the call.

**Evidence.**

- `yog/tests/api/test_v2.c::test_obligations_are_collected_in_order_and_deduplicated`
  — three obligations in clause order, one duplicate removed, bound variables
  and typed arguments preserved.
- `yog/tests/api/test_v2.c` also asserts a `DENY` result carries no obligation.
- `tests/platform/test_laws.py::test_obligations_come_only_from_clauses_of_the_winning_kind`
  — 80 seeds; `ALLOW` may carry only allow obligations, `REQUIRE_APPROVAL` only
  approval obligations, `DENY` none, and the list is de-duplicated.
- `tests/platform/test_gateway.py::test_safe_calls_run_with_obligations_applied`
  — the gateway performs `audit`, `rate_limit` and `max_output_bytes`, and the
  audit record contains a hash of arguments, not the arguments.
- `tests/platform/test_gateway.py::test_unknown_obligation_means_refuse` and
  `tests/security/red_team/test_bypass.py::test_unknown_obligation_refuses_the_call`
  — an obligation the enforcement point cannot perform refuses the call.
- `tests/security/red_team/test_audit_tamper.py::test_audit_records_do_not_store_raw_arguments`
  — obligation data does not leak argument values into the audit log.

**Observed.**

```
test_v2: PASS: test_v2 (133 checks)
49 passed  (tests/platform/test_gateway.py)
542 passed  (tests/platform/test_laws.py)
95 passed  (tests/security/red_team)
```

**Limits.** "Obligations are data" is an engine guarantee. Whether an
obligation is actually performed is a property of the enforcement point. The
included `Gateway` and sidecar enforce it and refuse unknown obligations; a
third-party enforcement point must do the same. The engine cannot force an
external caller to comply.

## 3. Fail closed

**Claim.** Any evaluation error, type error, limit violation or malformed
request is an error that callers treat as `DENY`.

**Evidence.**

- `yog/tests/security/test_security.c` — evaluation limits (steps, depth,
  solutions, memory, wall clock) stop runaway work and return `YOG_DENY`.
- `yog/tests/builtin/test_builtin.c::test_regex_invalid_patterns_fail_closed` —
  invalid patterns are refused, never treated as a match.
- `tests/security/red_team/test_bypass.py::test_policy_exception_is_a_denial`
  and `::test_unexpected_policy_responses_fail_closed` — exceptions, garbage
  responses, missing fields and wrong types become denials.
- `tests/security/red_team/test_sidecar_faults.py` — malformed bodies, oversized
  `Content-Length`, injected `decision` fields, tampered bundles and bad reloads
  are refused; the previous policy is kept.
- `tests/platform/test_sidecar_policy_faults.py` — engine crash, hang and garbage
  output are fail-closed.
- `tests/platform/test_gateway.py::test_a_malformed_call_is_denied_not_crashed`,
  `::test_unavailable_or_bad_policy_answers_deny`,
  `::test_downstream_failure_is_an_error_not_a_result`,
  `::test_unwritable_audit_log_blocks_the_call`.
- `tests/integration/test_real_http_gateway.py::test_sidecar_outage_is_fail_closed`.
- `tests/platform/test_agent_security.py` — malformed provenance, decoder limits,
  storage limits and nested trees all fail closed.

**Observed.**

```
test_security: PASS: test_security (129 checks)
test_builtin: PASS: test_builtin (138 checks)
95 passed  (tests/security/red_team)
```

**Limits.** Fail-closed behaviour is verified for the failure modes above, not
for every conceivable fault. A crash in a path no test exercises, or a bug in a
third-party enforcement point, is outside this evidence. This is why the 1.0
gate still requires an independent security review.

## 4. Structured requests resist fact-forging (partial)

**Claim (rewritten).** A JSON request is flattened into typed facts by a strict
C parser; its values never pass through policy text. Duplicate keys, unknown
fields and forged top-level fields are rejected, so agent-chosen arguments
cannot add facts, change the actor, environment, state or clock, or append
policy text.

**What was withdrawn.** The earlier bullet said "injection-proof requests". That
is too strong: the parser guarantees that request values are data and that the
request shape is strict. It does not decide whether the **caller** built the
request from trusted inputs, and it does not make tool arguments safe to act on
downstream. Both limits are stated below.

**Evidence.**

- `yog/tests/api/test_json.c` — strict field checking (`unknown request field`,
  `unknown field` in `state`), typed flattening, rejection of a built-in name
  used as a fact, and a test that a forged fact's text is only visible as
  *data* to a policy that asks for that text.
- `tests/platform/test_decision_replay.py::test_duplicate_json_keys_are_rejected`
  — a request with two `actor` keys is refused (`duplicate object key`) and never
  produces `ALLOW`. The parser does not let a later value silently win.
- `tests/platform/test_decision_replay.py::test_shuffled_fact_order_does_not_change_the_decision`
  — all six orderings of three independently supplied facts produce the same
  `ALLOW`, and adding a matching `role(..., "banned")` fact still wins with
  `DENY` regardless of order. Fact order is not a lever for the agent.
- `tests/security/red_team/test_bypass.py::test_agent_cannot_choose_actor_environment_state_or_clock`,
  `::test_agent_cannot_smuggle_extractor_facts_through_argument_names`,
  `::test_argument_keys_cannot_add_a_new_top_level_fact`,
  `::test_unknown_or_fact_shaped_tool_name_is_denied`.
- `tests/security/red_team/test_poisoned_context.py::test_agent_cannot_supply_a_decision_in_the_arguments`,
  `::test_poisoned_output_is_data_and_never_grants_a_tool`,
  `::test_poisoned_output_does_not_rewrite_the_active_policy`.
- `tests/platform/test_gateway.py::test_agent_cannot_forge_extractor_facts_by_naming_its_arguments`,
  `::test_actor_env_and_state_cannot_be_supplied_by_the_agent`,
  `::test_injected_instructions_in_tool_output_still_hit_the_policy`.
- `tests/security/red_team/test_sidecar_faults.py::test_a_decision_field_in_the_request_is_rejected`.

**Observed.**

```
test_json: PASS: test_json (161 checks)
9 passed   (tests/platform/test_decision_replay.py)
95 passed  (tests/security/red_team)
49 passed  (tests/platform/test_gateway.py)
```

**Limits.** The guarantee holds **when the enforcement point builds the
request**. The engine entry points (`check-json`, `yog_check_json`) also accept
a `facts` array from whoever calls them; the engine cannot tell whether those
facts came from a trusted source. The included `Gateway` derives facts from
extractors, principals and history — never from the agent's argument names —
and the red-team suite covers that path. A third-party caller that puts
agent-controlled text into `facts` or `state` is outside this guarantee, which
is why the verdict is **Partial** and not "Verified".

The claim also does **not** say tool arguments are safe to pass downstream:
shell, SQL, HTTP and Kubernetes extractors report `parsed: false` rather than
guessing, and the downstream tool still needs its own defences. Extraction is
covered by the golden extractor cases and the red-team bypass suite.

## 5. Deterministic for the same policy, state version and inputs

**Claim (rewritten).** The engine never reads a clock, a file or the network.
State and time arrive in the request, so a decision can be replayed from the
request and the policy **when the policy text, the state version and the inputs
are unchanged**. The claim is not that unrelated inputs, policies or state
produce the same decision — they are supposed to differ.

**Evidence.**

- `tests/platform/test_laws.py::test_evaluation_is_deterministic` — 60 seeds on
  the Python reference; the full result (decision, reason, obligations) is
  identical on repeat.
- `tests/platform/test_decision_replay.py` (added by PR #40) — on the real C
  engine, the same request is evaluated **200 times** on one engine and once on
  each of **five fresh processes**. It covers one allow and one deny and asserts
  the decision, reason and obligation names are identical every time. A separate
  test proves the two requests really produce different decisions, so the replay
  test cannot pass vacuously.
- `tests/platform/test_decision_replay.py::test_shuffled_fact_order_does_not_change_the_decision`
  — the order in which independent facts arrive is not part of the input: all
  six permutations give the same result.
- `tests/platform/test_decision_replay.py::test_decision_output_hash_is_stable_across_platforms`
  — a SHA-256 digest over five gateway requests and all six fact orderings is
  pinned in the test. It is produced on Windows and re-computed on Linux and
  macOS in CI, so a decision, reason or obligation that changes on one platform
  fails the build.
- `tests/platform/test_decision_replay.py::test_audit_entries_are_stable_apart_from_the_chain`
  — with a fixed clock, the same audit fields produce identical records apart
  from `seq`, `prev_hash` and `hash`.
- `yog/tests/differential/diff_v2.py` and `diff_small_models.py` — the C engine
  and the independent Python reference agree on every compared request, so
  determinism of the reference transfers to the C engine on those spaces.
- Static scan: no clock, file, network, random or process-spawning symbol in the
  engine sources:

  ```sh
  git grep -n -E '\b(fopen|fread|open\(|socket|connect\(|time\(|clock\(|gettimeofday|rand\(|system\(|popen|dlopen|getenv)' -- yog/src yog/include
  # 0 matches
  ```

  (`yogc` itself is a command-line front end and does read policy files; the
  *engine* under `yog/src` and `yog/include` does not.)

**Observed.**

```
542 passed  (tests/platform/test_laws.py)
9 passed    (tests/platform/test_decision_replay.py)
all 2393 comparisons agree (893 curated, 1500 random over 60 policies)
all 39384 comparisons agree: 1641 policies x 24 requests
```

**Limits.** This is behavioural evidence, not a proof. The replay test covers
two requests and five restarts, not every policy, and the cross-platform digest
covers the curated corpus rather than arbitrary policies. The static scan is a
grep for known I/O symbols, not a whole-program analysis. Compiler, libc or
allocator nondeterminism that changed only internal state (not the result) would
not be caught, and is not claimed to matter for replayability of the decision.

Replay is scoped: the same policy text, the same state version/values and the
same inputs (`args`, `env`, `now`, `facts`). Changing any of them is expected to
change the decision. An operator who deploys a different policy and expects the
old decisions has a change-management problem, not a determinism claim.

## 6. Declarative: no I/O, no native calls, no recursion; linear-time regex

**Claim.** The language has no I/O, no native calls and no recursion. `matches`
uses linear-time regular expressions with no backtracking.

**Evidence.**

- `yog/src/sema/sema.c` check **C5** rejects a cyclic rule dependency graph;
  `yog/tests/sema/test_sema.c::test_recursion_is_rejected` and
  `yog/tests/engine/test_yog.py` cover it.
- `yog/src/builtin/builtin.c` implements `matches` with a Thompson NFA:
  "There is no backtracking, so matching time is O(text * program)". The matcher
  has hard caps (`RE_MAX_NODES 512`, `RE_MAX_INSTR 1024`, `RE_MAX_DEPTH 32`).
- `yog/tests/builtin/test_builtin.c::test_regex_is_linear_on_hostile_patterns`
  — `(a+)+$` against a long `a…b` string stays linear.
- `tests/platform/test_laws.py::test_the_classic_catastrophic_pattern_is_linear`
  — `(a*)*b` against 600 `a`s plus `!` returns quickly.
- `tests/platform/test_laws.py::test_random_regular_expressions_compile_or_are_refused_and_always_finish_quickly`
  — 60 random patterns either compile or are refused, and every run is bounded.
- `tests/platform/test_laws.py::test_path_normalisation_never_raises_and_never_escapes_the_base`
  — `under` normalises adversarial paths and cannot be escaped.
- Static scan (same command as claim 5): no file, clock, network, random,
  process or dynamic-loading symbol in `yog/src` / `yog/include`.
- No `native` / `ffi` / `extern` call primitive exists in the language
  grammar; the only extension points are the built-ins in `builtin.c`.

**Observed.**

```
test_sema: PASS: test_sema (27 checks)
test_builtin: PASS: test_builtin (138 checks)
542 passed  (tests/platform/test_laws.py)
```

**Limits.** "No native calls" means the *policy language* cannot call into
native code; the engine itself is C, as expected. "Linear-time" is bounded by
the matcher's node/instruction/depth caps, and the regex syntax is a deliberate
subset (no backreferences or lookaround). The regex implementation is tested,
not formally verified. The built-ins are covered by the conformance and
differential suites, not proved correct.

---

## What this document does not establish

- **No independent security review.** The six claims are checked by the
  project's own tests. A human reviewer outside the project has not audited the
  engine. Issue #38 and `docs/EXTERNAL_REVIEW_PACKAGE.md` track that gate.
- **No formal proof.** The decision laws are tested over generated and
  exhaustive-small spaces, not proved in a proof assistant.
- **No live-model or deployment evidence.** Offline policy interception is
  tested; live LLM attack-success rate, a live OpenFGA comparison and real beta
  deployments remain external work.
- **No performance claim.** Benchmarks are separate (`docs/BENCHMARKS.md`);
  this document says nothing about speed or superiority.
- **No third-party enforcement guarantee.** The engine returns obligations; a
  caller that ignores them is outside the trust boundary.

## Reproduction record

| Artefact | Command | Result |
| --- | --- | --- |
| `test_v2` | `yog/build/Debug/test_v2.exe` | 133 checks pass |
| `test_json` | `yog/build/Debug/test_json.exe` | 161 checks pass |
| `test_builtin` | `yog/build/Debug/test_builtin.exe` | 138 checks pass |
| `test_sema` | `yog/build/Debug/test_sema.exe` | 27 checks pass |
| `test_security` | `yog/build/Debug/test_security.exe` | 129 checks pass |
| decision laws | `pytest tests/platform/test_laws.py -q` | 542 passed |
| gateway | `pytest tests/platform/test_gateway.py -q` | 49 passed |
| replay | `pytest tests/platform/test_decision_replay.py -q` | 9 passed |
| red team | `pytest tests/security/red_team -q` | 95 passed |
| conformance | `run_conformance.py --yogc <yogc>` | 38 + 21 + 10 cases pass |
| small models | `diff_small_models.py --yogc <yogc>` | 39,384 comparisons agree |
| curated/random differential | `diff_v2.py --yogc <yogc>` | 2,393 comparisons agree |
