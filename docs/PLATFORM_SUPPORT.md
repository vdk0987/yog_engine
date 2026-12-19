# Platform Support and Evidence Limits

This page states which platforms YOG is built and tested on, which artefacts
exist, and — just as important — what the evidence does **not** cover. It is the
source of truth for "does this work on my machine?" questions.

Last updated: 2026-12-07.

## Release matrix (1.0)

| Platform | Release artefact | CI build + tests | Higher-cost evidence |
| --- | --- | --- | --- |
| Linux x86_64 (glibc) | `yog-linux-x86_64.tar.gz` | `c-tests` on `ubuntu-latest` | ASan/UBSan, libFuzzer, container smoke, nightly soak |
| Windows x86_64 | `yog-windows-x86_64.zip` | `c-tests` on `windows-latest` | local Debug + Release runs (see `docs/RELEASE_DRY_RUN.md`) |
| macOS arm64 | `yog-macos-arm64.tar.gz` | `c-tests` on `macos-latest` | none beyond CI |
| macOS x86_64 | **none** | not built | source build only |
| WebAssembly | `yog-wasm.tar.gz` | `wasm` job (non-blocking) | none; no browser/Node matrix |
| Python wheel | one per OS | `bindings` job | installed-wheel smoke test on Windows |
| Rust crate | `cargo package --list` | `bindings` job | none |
| Go adapters (benchmarks) | not published | compiled by `bench` | none |

The exact workflow is `.github/workflows/release.yml`; the local dry run is in
`docs/RELEASE_DRY_RUN.md`.

## What is tested where

| Area | Linux | Windows | macOS | WASM |
| --- | --- | --- | --- | --- |
| C unit tests (`test_*`) | yes | yes | yes | n/a |
| ASan/UBSan | yes | no | no | no |
| libFuzzer campaigns | yes | no | no | no |
| Red team (95 tests) | yes | yes | yes | no |
| Soak (2,000 decisions in CI) | yes | no (local only) | no | no |
| Container smoke (Docker) | yes | no | no | n/a |
| Kubernetes manifest test | yes | yes | yes | n/a |
| Real HTTP/MCP/framework integration | yes | yes | yes | n/a |
| `yogc` command | yes | yes | yes | no |
| Python binding | yes | yes | yes | n/a |
| Rust binding | yes | yes | yes | n/a |
| Node wrapper | n/a | n/a | n/a | yes (one run) |

"yes" means the job runs on that OS in CI on every pull request unless the table
says otherwise. The WASM job is `continue-on-error`, so a WASM failure does not
block a merge; treat it as evidence, not a gate.

## Known gaps

- **No hosted service, no fleet.** Nothing here proves behaviour under a real
  load balancer, multi-replica registry sync, or a network partition. Those are
  pilot/Beta gates (`docs/PILOT_GATES.md`, issue #49).
- **No Windows Server, ARM Linux, musl/Alpine or 32-bit build.** Only the three
  matrix rows above are release-tested.
- **No macOS Intel artefact.** `macos-latest` is arm64 and Intel runners are on a
  retirement path. Intel Macs can build from source but are not release-tested;
  the decision and revisit conditions are in `docs/RELEASE_DRY_RUN.md`.
- **No browser matrix for WASM.** The Emscripten build is exercised by the Node
  test wrapper; Chrome/Firefox/Safari and bundlers are not in CI.
- **Windows Application Control.** Some Windows machines block freshly built
  executables. CI is the reliable Windows test path; see `yog/README.md`.
- **Docker may be unavailable locally.** The container smoke test is CI-gated and
  skips where there is no daemon.
- **C standard library and compiler.** Only the CI toolchains (GCC/Clang on
  Linux/macOS, MSVC on Windows) are tested. Other compilers may work but are not
  evidence.
- **No continuous fuzzing corpus.** See issue #46.

## What a green CI run proves

- the code compiles on the three OS families;
- the C tests, platform tests, red-team suite and integration contracts pass;
- the engine and the Python reference agree on the differential corpus;
- the bindings import and make decisions.

It does **not** prove production readiness, absence of vulnerabilities, or
correctness for a policy you have not tested. The README's status banner and
`docs/CLAIMS_VERIFICATION.md` say this explicitly.

## Reporting a platform problem

Open a bug report with the OS, compiler, commit and the failing command. If the
platform is not in the release matrix, say so; a source-build failure is still
useful, but it is not a release blocker by itself.

Related tracking issues: #44 (cross-platform release evidence + Windows soak),
#46 (fuzzing depth), #47 (legal review), #48 (live external validation), #49
(beta programme).
