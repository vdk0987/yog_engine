# A3 Scoping and Feasibility

**Status: provisional.** The repository does not define A3-1, A3-2 or A3-3. This
note maps them to the labels used in the release conversation — **agent
harness**, **HPC**, and **quality gated on B2 evidence** — and records what can
be executed now, what needs an external resource, and what "done" would mean.
If the authoritative definitions differ, replace the mapping; the dependency and
evidence analysis below still applies.

Last updated: 2026-12-07.

## 0. Prerequisite checks (requested before A3)

| Check | Status | Evidence |
| --- | --- | --- |
| Verify claims before marketing them (B2-1 → A3-3) | done; **partial verdict** | `docs/CLAIMS_VERIFICATION.md` in PR #41 |
| Stop unverifiable numbers | done | README known gaps, `docs/PLATFORM_SUPPORT.md`, `docs/BENCHMARKS.md` scope rules |
| B3-1 "green" defined strictly | done | `docs/VERIFICATION_LOG.md` in PR #40 |
| `v1.0.0` gated on #38 + external review | unchanged and correct | `docs/ONE_ZERO_FREEZE_CHECKLIST.md`, issue #38 |
| Deleted-branch safety check | done **after** deletion; verified safe | `docs/VERIFICATION_LOG.md`, "Branch cleanup verification" |
| "Injection-proof" wording withdrawn | done | README + `docs/CLAIMS_VERIFICATION.md`: "structured requests resist fact-forging", verdict **Partial** |
| "Deterministic" scoped to policy/state/inputs | done | README + `docs/CLAIMS_VERIFICATION.md` claim 5 |

The instruction that triggered this note was truncated after "…the same policy,
state version a…". If it contained further fixes, they are not covered here.

## 1. A3-1 — live agent harness

**Assumed goal.** Run an agent-level attack harness against the real policy
path and record an attack-success rate (ASR), rather than the offline
policy-interception results the project already has.

**What already exists**

- `benchmarks/agent_security/run_agentdojo_live.py` — live runner.
- `benchmarks/agent_security/evaluate_agentdojo.py`, `evaluate_injecagent.py`,
  `evaluate_owasp.py`, `evaluate_info_flow.py` — offline evaluators with results.
- `benchmarks/agent_security/policies/*.yog` — policies used by the harness.
- `docs/AGENT_SECURITY_REPORT.md` — states that its numbers are **offline
  policy interception**, not live ASR.

**What is missing**

- A model/API budget and a pinned model version.
- A recorded run with seed, task count, date, commit and cost.
- A decision on whether the harness intercepts at the tool boundary only (which
  is what the policies can enforce) or also claims end-to-end agent safety.

**Executable now?** No. The code path is tested in dry-run mode; the live run
needs an API key and spend. This is the same gate as issue #48.

**Definition of done**

1. `run_agentdojo_live.py` executes against a pinned model and a fixed seed.
2. The report records model version, date, commit, task count, ASR, and the
   policy versions used.
3. The report repeats the limitation: the harness measures tool-call
   interception, not whether a model can be socially engineered outside it.
4. The result is reproducible from a documented command and budget.

**Effort** 1–2 days of engineering once a key and budget exist; the risk is
model/API drift, not missing code.

## 2. A3-2 — HPC / large-scale study

**Assumed goal.** Produce a scale study on HPC hardware: policy size, request
throughput and latency percentiles at a scale a laptop cannot reach.

**What already exists**

- `benchmarks/` generators, adapters and result schemas.
- `benchmarks/results/linux/` boundary, equivalence and stress data.
- `docs/BENCHMARKS.md` and `docs/BENCHMARK_REVIEW.md` with stated boundaries
  (cold/load/warm/service) and hardware/commit requirements.
- `tests/soak/soak.py` for correctness under sustained load (2,000 decisions in
  CI; 20,000 is the stated larger target).

**What HPC would add — and what it would not**

- It adds scale and a second hardware profile. It does **not** add correctness
  evidence; correctness comes from the test and differential suites.
- HPC is a poor fit for the sidecar/gateway path: it is a single-process,
  I/O-bound service. The useful experiment is a **many-core, single-node**
  sweep of the in-process engine plus a separate single-node service sweep.
- A cross-engine speed claim needs OPA/Cedar/Casbin on the same node, same
  requests and same commit; without that, the result is a YOG scaling curve,
  not a comparison.

**What is missing**

- Cluster access, a scheduler account and a pinned node type (tracked in
  issue #53).
- A run manifest: commit, compiler, flags, CPU model, memory, kernel, request
  corpus hash.
- A budget for the comparison engines (Go/Rust toolchains on the node).

**Executable now?** No cluster is available. A single large cloud VM can produce
a weaker but honest data point; it still costs money and must be labelled as
one node, not HPC.

**Definition of done**

1. A pre-registered run manifest and corpus are committed.
2. Raw results and the analysis script are archived with the run.
3. `docs/BENCHMARKS.md` names the hardware, boundary and commit, and does not
   generalise beyond them.
4. If a comparison is claimed, every engine ran on the same node and corpus.

**Effort** 2–4 days of engineering plus machine time; blocked externally.

## 3. A3-3 — quality gate on B2 evidence

**Assumed goal.** Make release quality a function of verified claims and
recorded evidence, not of feature count or test-count marketing.

**What already exists**

- B2-1: six claims with verdicts and rerunnable evidence (PR #41). Five
  verified; the request-integrity claim is **Partial** and narrowed.
- B3-1: local-vs-CI verification log and replay tests (PR #40).
- B3-2: ABI freeze and 1.0.0 version bump (PR #39); ABI policy and manifest
  (PR #42).
- B3-3: internal security pre-review (merged, #37); independent review still
  open (#38).
- `docs/ONE_ZERO_FREEZE_CHECKLIST.md`: the explicit remaining gates.

**Gap**

The gate is **documented but not enforceable**: there is no checklist script
that fails a release when a claim lacks evidence, when the README contains a
banned phrase without a limit, or when a required document is missing.

**Executable now?** Yes, as a repository check. A small `tools/claims_gate.py`
can:

- require `docs/CLAIMS_VERIFICATION.md` to contain a verdict for each of the six
  bullets and fail on `PLACEHOLDER`/`TBD`;
- scan `README.md` for a small denylist (`production-ready`, `proven`,
  `injection-proof`, `faster than`) unless the line also names a limit;
- require the frozen ABI manifest check (`tools/abi_snapshot.py --check`) and
  the version test to pass;
- print the external gates (#38, #48, #49) that it **cannot** satisfy, and exit
  non-zero only for repository-controlled failures.

That is a code change and should be its own PR; it is tracked in issue #52. It
must not pretend to satisfy the external gates.

**Definition of done**

1. The gate runs in CI and fails on a missing or placeholder verdict.
2. It fails on an unqualified banned phrase in `README.md`.
3. Its output separates "repository evidence" from "external gate not
   satisfied".
4. The README documents what the gate does and does not cover.

## 4. Recommendation

| Task | Can be completed in this repository now? | Blocker | Tracking |
| --- | --- | --- | --- |
| A3-1 live agent harness | no | API key + model budget | #48 |
| A3-2 HPC study | no | cluster access + machine time | #53 |
| A3-3 quality gate | yes | none; implement as its own PR | #52 |

If A3-3 is the intended meaning, it is the only A3 item that should be built
before the 1.0 tag. A3-1 and A3-2 should stay open with the acceptance criteria
above and must not be represented as done.

## 5. Open question

Paste the authoritative A3-1/A3-2/A3-3 definitions if this mapping is wrong.
Without them, this document is the evaluation: one item is buildable, two are
externally blocked, and none of the three can substitute for the independent
security review or the beta programme.
