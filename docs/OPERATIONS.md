# Operating YOG

Status: written for the Python platform in `yog_platform/`. The real-engine HTTP, MCP SDK and framework
integration tests pass locally. Docker is unavailable on that host, so the container smoke test is gated by the
blocking `pilot-integration` CI job. The Kubernetes manifest has a structural security-context test but has not been
applied to a cluster. The sign-off checklist, including the red-team and soak prerequisites, is
[`PILOT_GATES.md`](PILOT_GATES.md).

## Deployment shapes
- **In-process** (`yog_platform.gateway`, `claude_hook`): simple, but agent code can bypass it.
- **Sidecar** (`python -m yog_platform serve`): an HTTP PDP. Enforcement is real only if the agent has no
  credentials and no network path to the tools except through a gateway that calls the sidecar.
- **Claude Code**: add `examples/claude_code/guard.yog` through a `PreToolUse` hook (see `yog_platform/claude_hook.py`).

## Pilot integration checks

`tests/integration/` uses the compiled C engine, ephemeral loopback ports and stdio only; it makes no model or
external-service calls.

- Verified locally: HTTP sidecar -> `HttpPDP` -> `Gateway` -> downstream for ALLOW, DENY, surfaced approval and a
  stopped sidecar; official MCP Python SDK client/server through `McpProxy`, including output truncation and
  approval metadata; real LangChain `StructuredTool` and OpenAI Agents `function_tool` invocation.
- CI-gated: `deploy/Dockerfile` is built and run as UID 10001 with a read-only root filesystem and writable
  `/tmp`. The smoke test checks health, policy info, all three decisions, metrics and the audit hash chain.
- The Kubernetes manifest now mounts `/tmp` and sets CPU/memory requests and limits. It has not been deployed or
  load-tested on a cluster.

## Keys and bundles
1. `python -m yog_platform bundle keygen --out keys/ --key-id main` (keep the private key offline or in a secret store).
2. `bundle build --dir policy/ --version N --key ... --key-id main --out policy.yogb --self-tests tests.json`.
3. Sidecars get only the public key (`--pub main:main.pub`). Rotate by trusting both keys, signing with the new one,
   then dropping the old.
4. Bundles expire (`--days`), and a sidecar refuses a lower version than it runs (downgrade protection).

## Rollout and rollback
`Syncer` (`--registry DIR|URL --channel stable`) stages a new bundle, runs its self-tests, then swaps atomically.
A failed self-test or bad signature leaves the running policy untouched.

## State consistency contract
YOG never reads a clock or a database. The caller supplies `state` (with `state_version`) and `now`; the decision
echoes them. The gateway owns freshness: reject state older than your bound, and keep counters (rate limits) in a
store outside YOG. Replaying a request with the same policy and state gives the same decision.

## Trying a policy first: shadow mode
`serve --shadow`, `claude_hook --shadow` and `Gateway(mode="shadow")` decide and audit exactly as in enforcement but
never block: the sidecar answers ALLOW with `enforced: false` and the real answer in `shadow_decision`; the gateway
audits `would_have_status` / `would_have_decision`; obligations other than `audit` are not performed and no approval
is created. Roll out in three steps: run in shadow, read the audit log (and the `shadow_would_deny` /
`shadow_would_approve` metrics) for false positives, then switch to enforcement. Malformed calls are still refused by
the gateway; a client must not use shadow mode as a security control.

## Failure behaviour
Any engine crash, hang, missing policy or audit-write failure yields DENY with an error. Clients must treat anything
but an explicit ALLOW as a refusal. A partition between gateway and sidecar means deny unless you configure an explicit,
logged read-only allowlist (not provided by default).

## Observability
- `GET /metrics`: Prometheus text: decision counts by outcome, errors, cache hits and a `yog_decision_seconds`
  latency histogram. `GET /healthz`.
- `serve --decision-log FILE`: one OPA-shaped JSON line per decision (`decision_id`, `path`, `input_hash`, `result`,
  `bundles.policy.revision`, `metrics.timer_decision_ns`). Requests are not logged unless you add
  `--decision-log-input` (values redacted; `--decision-log-raw` keeps them). A decision-log write failure is counted
  (`decision_log_failures`) and never changes a decision; the hash-chained audit log is the tamper-evident record.
- `serve --otlp-endpoint http://collector:4318`: exports the counters and the latency histogram as OTLP/HTTP JSON metrics
  every `--otlp-interval` seconds on a background thread; export failures are swallowed and counted. Trace export
  is not implemented.

## Known gaps
No supervised soak test, no external security review, no published packages. See `docs/ROADMAP.md`.
