# YOG 1.0 External Beta Programme

This kit defines the onboarding, verification, and exit criteria for external beta participants running YOG in staging or non-critical production workloads.

## 1. Prerequisites

1. **Deployment target**: Linux container (`deploy/Dockerfile`), Kubernetes (`deploy/kubernetes/sidecar.yaml`), or in-process Python wheel (`bindings/python`).
2. **Policy bundle keys**: Generate an Ed25519 keypair via `python -m yog_platform bundle keygen`.
3. **Observability**: Enable Prometheus `/metrics` scraping and/or `--otlp-endpoint` for OTLP/HTTP metrics and traces.
4. **Shadow mode first**: Start with `--shadow` enabled to observe `shadow_would_deny` / `shadow_would_approve` rates before enforcing.

## 2. Beta Onboarding Checklist

- [ ] Sidecar deployed as non-root (`10001:10001`) with `--read-only` rootfs and writable `/tmp` + `/audit`.
- [ ] Signed policy bundle loaded and verified at startup (`/v1/policy` returns expected `policy_hash`).
- [ ] Audit log chain verified with `python -m yog_platform audit verify <path>`.
- [ ] Framework adapter (HTTP Gateway, MCP proxy, LangChain, OpenAI Agents, or Claude SDK hook) tested end-to-end.
- [ ] Baseline latency (`yog_decision_seconds`) and error counters (`yog_engine_errors_total`, `yog_audit_failures_total`) confirmed nominal.

## 3. Feedback & Incident Reporting

Beta participants record findings using the template below:

- **Environment**: OS / Kubernetes version / container runtime / YOG version or commit.
- **Workload**: Requests/sec, policy size (clauses/facts), adapter used.
- **Observed vs Expected**: Decision mismatch, latency spike, or operational friction.
- **Artifacts**: Redacted policy snippet, request JSON, and `/metrics` snapshot.

## 4. Beta Exit Criteria (Gate to 1.0)

- At least **2 independent external teams** complete a 14-day staging/shadow soak with zero unmitigated `yog_internal_errors_total` or `yog_audit_failures_total`.
- Zero P0/P1 policy bypass, crash, or fail-open regressions reported.
- Documentation gaps identified during onboarding are resolved in [TUTORIAL.md](TUTORIAL.md), [COOKBOOK.md](COOKBOOK.md), and [OPERATIONS.md](OPERATIONS.md).
