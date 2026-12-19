# YOG 1.0 Release Freeze Checklist

Gates tagging `v1.0.0` and publishing packages to PyPI, crates.io and npm.
Updated 2026-12-07. A checked box means the work is in a pull request or merged,
not that the tag is safe to cut; section 5 is the decision.

## 1. Technical and CI Gates (Repository)

- [x] **Linux benchmark evidence and claims reconciliation** (PR #27)
- [x] **Pilot integration gates** — HTTP, MCP, LangChain, OpenAI Agents, Claude
      SDK hook, container and Kubernetes checks (PR #28)
- [x] **Robustness campaigns** — `fuzz_compile`/`fuzz_builtin`, 95-test red-team
      suite, multi-threaded soak (PR #29)
- [x] **Release packaging and observability** — wheel, `release.yml`,
      `SHA256SUMS.txt`, Cosign signing, traces (`feat/release-packaging`)
- [x] **External review package, beta kit and SemVer/deprecation policy**
      (`feat/one-zero-freeze`)
- [x] **Claim verification** — five claims verified with named limits; the
      request-integrity claim is **Partial** and narrowed to "structured
      requests resist fact-forging" (PR #41, `docs/CLAIMS_VERIFICATION.md`)
- [x] **Local-vs-CI verification log and replay tests** (PR #40)
- [x] **Supply-chain scans, SBOM, root `SECURITY.md`, templates** (PR #43)
- [ ] **All stacked PRs merged to `main`** and `ci.yml` green on `main` across
      Linux, Windows and macOS.
- [ ] **Release workflow dispatched on the final commit**, with the run id and
      artifact list recorded in `docs/RELEASE_DRY_RUN.md` (needs `Actions:
      write`; issue #44).

## 2. ABI and Interface Freeze

- [x] `yog/include/api/yog.h` version is `1.0.0`; the ABI is frozen in
      `abi/yog-1.0.json` and checked by `tools/abi_snapshot.py --check` in CI
      (PRs #39 and #42).
- [x] `bindings/python/pyproject.toml`, `bindings/rust/Cargo.toml` and
      `bindings/wasm/package.json` are at `1.0.0` (PR #39).
- [x] `CHANGELOG.md` has the `1.0.0` entry (PR #39).
- [x] The 1.x change procedure is written down (`docs/ABI_POLICY.md`, PR #42).
- [ ] Merge #39/#42 and confirm the ABI check and version test are green on
      `main`, not only on the PR.

## 3. Documentation and Evidence

- [x] Platform matrix and evidence gaps (`docs/PLATFORM_SUPPORT.md`, PR #50).
- [x] 10-minute quickstart and 3-minute demo script (`docs/QUICKSTART.md`,
      `docs/DEMO.md`, PR #50).
- [x] Legal-review scope and sign-off template (`docs/LEGAL_REVIEW.md`, PR #50);
      the review itself is **not performed**.
- [x] Audit-log retention, redaction and checkpoint policy
      (`docs/AUDIT_LOG_POLICY.md`, PR #43).
- [x] A3-1/A3-2/A3-3 scoping and feasibility (`docs/A3_SCOPING.md`, PR #51).
- [ ] Demo recorded and a documentation site published (issue #45).
- [ ] Windows nightly soak and per-platform container evidence (issue #44).
- [ ] Continuous fuzzing corpus and longer nightly campaigns (issue #46).

## 4. External Gates (Non-Repository)

These cannot be satisfied by a commit. Do not mark them done from inside the
repository.

**Blocking the tag** (the existing freeze decision):

- [ ] **Independent security review** completed and signed off in
      [`EXTERNAL_REVIEW_PACKAGE.md`](EXTERNAL_REVIEW_PACKAGE.md) with zero open
      Critical/High findings (issue #38).
- [ ] **External beta programme** exit criteria met
      ([`BETA_PROGRAMME.md`](BETA_PROGRAMME.md), issue #49).

**Must be stated as "not done" in the release notes** unless they complete:

- [ ] Legal review of licence, dependencies, export control and retention
      (issue #47).
- [ ] Live LLM attack-success-rate run and live OpenFGA comparison
      (issue #48).
- [ ] HPC-scale study (A3-2, `docs/A3_SCOPING.md`).

## 5. Tag and Publish

- [ ] Create a signed tag `v1.0.0` on `main` and push it.
- [ ] Verify the GitHub Release contains the multi-OS archives, wheels,
      `yog-wasm.tar.gz`, `sbom.cdx.json`, `SHA256SUMS.txt`, and the Cosign
      `.sig`/`.pem`.
- [ ] Publish `yog-policy` to PyPI, `yog` to crates.io, and
      `yog-engine-wasm` to npm.
- [ ] Re-read `docs/CLAIMS_VERIFICATION.md` and the README known gaps against the
      release notes; remove any statement the evidence does not support.
