# External Security Review Package

This document provides everything an independent security reviewer needs to audit the YOG C engine, platform sidecar, and cryptographic boundaries without prior repository context.

## 1. Review Scope

| Component | Path | Security Properties |
| --- | --- | --- |
| C11 Engine & ABI | `yog/src/`, `yog/include/api/yog.h` | Memory safety, bounded evaluation (`YogLimits`), fail-closed errors, default-deny, `deny` precedence |
| Bundle Signing & Verification | `yog_platform/bundle.py`, `yog_platform/ed25519.py` | Ed25519 signature verification, version rollback floor, expiry (`not_after`), self-tests before swap |
| HTTP Sidecar & Audit Log | `yog_platform/sidecar.py`, `yog_platform/audit.py` | Fail-closed on engine/audit failure, 1 MiB body limit, hash-chained audit log (no raw secret/PII leakage) |
| Enforcement Adapters | `yog_platform/gateway.py`, `yog_platform/adapters/`, `yog_platform/mcp_proxy.py` | Fail-closed obligation handling, approval token anti-replay, argument redaction |
| Deployment Hardening | `deploy/Dockerfile`, `deploy/kubernetes/sidecar.yaml` | Non-root UID `10001`, read-only rootfs, dropped capabilities |

## 2. Threat Model & Reference Docs

- [THREAT_MODEL.md](THREAT_MODEL.md) — Trust boundaries and attacker capabilities.
- [SECURITY.md](SECURITY.md) — Security controls and vulnerability reporting.
- [SPEC.md](SPEC.md) — Formal language and evaluation semantics.
- [ROBUSTNESS.md](ROBUSTNESS.md) — Fuzzing, red-team, and soak methodology and local evidence.

## 3. Reproducing Verification Locally

```bash
# 1. Build C engine with ASan + UBSan (Linux/macOS)
cmake -S yog -B yog/build-asan -DCMAKE_BUILD_TYPE=Debug -DYOG_SANITIZE=ON
cmake --build yog/build-asan --parallel
ctest --test-dir yog/build-asan --output-on-failure

# 2. Differential, conformance, and property tests
YOGC=yog/build-asan/yogc
python yog/tests/differential/diff_vs_python.py --yogc "$YOGC"
python yog/tests/conformance/run_conformance.py --yogc "$YOGC"
python yog/tests/property/property_conformance.py --yogc "$YOGC"

# 3. Red-team and soak suites
YOGC="$PWD/$YOGC" python -m pytest tests/security/red_team tests/soak -q

# 4. libFuzzer targets (Clang)
cmake -S yog -B yog/build-fuzz -DCMAKE_C_COMPILER=clang -DCMAKE_BUILD_TYPE=RelWithDebInfo -DYOG_FUZZ=ON -DYOG_SANITIZE=ON
cmake --build yog/build-fuzz --target fuzz_compile fuzz_builtin --parallel
```

## 4. Reviewer Sign-Off Template

| Field | Value |
| --- | --- |
| Reviewer / Organization | _TBD_ |
| Commit / Tag Reviewed | _TBD_ |
| Date | _TBD_ |
| Critical / High Findings | _0 open required for 1.0_ |
| Disposition | `[ ] Approved for 1.0` / `[ ] Changes Requested` |
| Notes / Report Link | _TBD_ |
