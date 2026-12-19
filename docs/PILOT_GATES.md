# Pilot readiness gates

Status: **repository-side gates complete; pilot sign-off blocked on the
environment-specific cluster/load run, the independent review and (for any
live-model claim) a model run.** This file is the checklist a pilot owner signs.
It separates what the repository can prove from what only a deployment
environment can prove.

The target is the roadmap's "pilot-ready (single node, internal)" level:

- sidecar, signing, audit log and resource limits;
- extractors for the real tools;
- a red-team pass;
- a production gateway, not an in-process guard the agent can bypass.

## Gate table

| Gate | Requirement | Evidence | State |
| --- | --- | --- | --- |
| G1 | The real C engine answers HTTP, MCP and framework calls | `tests/integration/test_real_http_gateway.py`, `test_real_mcp.py`, `test_real_frameworks.py`; blocking `pilot-integration` CI job | **done** |
| G2 | The four real framework paths are exercised, not mocked | LangChain `StructuredTool`, OpenAI Agents `function_tool`, official MCP SDK stdio, and the Claude Agent SDK `HookMatcher`/hook contract | **done** |
| G3 | Signed policy bundles are loaded and a bad signature/downgrade is refused | `tests/platform/test_bundle_audit_approvals_cache.py`, `test_sidecar_policy_faults.py` | **done** |
| G4 | Decisions are audited with a tamper-evident hash chain | `yog_platform/audit.py`, container smoke test | **done** |
| G5 | Approvals are bound to the request hash, policy hash and expiry, and are single use | `yog_platform/approvals.py`, gateway/proxy tests | **done** |
| G6 | Resource limits fail closed (steps, depth, solutions, wall clock, memory) | `yog/tests/security/test_security.c`, `tests/platform` | **done** |
| G7 | The sidecar runs non-root, with a read-only root filesystem and a writable `/tmp` only | `deploy/Dockerfile`; container smoke in the blocking CI job; Kubernetes manifest test | **done in CI** |
| G8 | The Kubernetes manifest is structurally safe (no host namespaces, no privileged container, resource bounds, probes) | `tests/integration/test_kubernetes_manifest.py` | **done** |
| G9 | The manifest has been applied to a real cluster and load-tested | none | **open (environment-specific)** |
| G10 | Observability: decision log, metrics and latency histogram | `docs/OPERATIONS.md`, `tests/platform/test_observability.py` | **done** |
| G11 | Red-team suite: bypass, forged context, poisoned output, replay, tamper, obligation omission | `tests/security/red_team/` (95 tests) and the blocking `robustness` CI job; see `docs/ROBUSTNESS.md` | **done** |
| G12 | Supervised soak test with memory and concurrency ceilings | `tests/soak/` (2,000 decisions in CI; 20,000 nightly) and the blocking `robustness` CI job | **done (bounded)** |
| G13 | A live model / full external agent scenario | none | **excluded from this effort (needs model budget)** |
| G14 | Independent external security review | none | **external; see task 5 package** |

## What "done in CI" means

G7 and G8 are verified by the blocking `pilot-integration` job on Ubuntu. Docker
was not installed on the authoring laptop, so the image and container runtime
were not exercised locally. This is an environment difference, not an untested
code path: the job builds the image, runs it as UID 10001 with a read-only root
filesystem, and checks health, policy metadata, all three decisions, metrics and
the audit chain.

## What "environment-specific" means

G9 cannot be completed from the repository. A pilot owner must:

1. push the image to the pilot registry and set the image digest in the
   manifest (never `:latest` in a pilot);
2. create the `yog-bundle` and `yog-public-keys` ConfigMaps from a signed
   bundle and its public key;
3. apply the manifest and confirm the readiness probe;
4. run a bounded load test at the expected requests/second and record p50/p99,
   memory and error rate;
5. run the red-team suite against the deployed address, not only locally.

Record the results in the sign-off table below.

## Sign-off

| Role | Name | Date | Result |
| --- | --- | --- | --- |
| Engine owner |  |  |  |
| Platform owner |  |  |  |
| Security reviewer |  |  |  |
| Pilot owner |  |  |  |

Do not mark the pilot ready while G9 or G14 is open. G13 is not a pilot blocker
when the pilot is an internal, scripted scenario; it is a blocker for any claim
about live-model attack success. G12 is bounded, not a 24-hour campaign; state
the iterations and runtime in the sign-off.
