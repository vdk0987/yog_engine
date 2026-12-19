# Completion status and hand-off log

Last updated: 2026-12-01 (task 5).

This file is the durable hand-off for the "finish everything except native
temporal/history, VM-level taint and the live external benchmarks" effort. Keep
it current on every branch so another session can resume without reading the
whole conversation.

## Branch stack

The work is deliberately stacked. Each PR targets the previous branch, so a
reviewer sees one task at a time.

| Order | Task | Branch | PR base |
| --- | --- | --- | --- |
| 1 | Linux evidence and stale-doc reconciliation | `feat/linux-benchmark-evidence` | `main` |
| 2 | Pilot readiness (frameworks, container, Kubernetes) | `feat/pilot-readiness-integrations` | task 1 branch |
| 3 | Fuzzing, red-team and soak | `feat/fuzz-redteam-soak` | task 2 branch |
| 4 | Packaging, signed releases, telemetry, user docs | `feat/release-packaging` | task 3 branch |
| 5 | External-review package, beta programme and 1.0 freeze | `feat/one-zero-freeze` | task 4 branch |

Items 6-8 from the original list (native C temporal/history, VM-level taint,
live LLM ASR / live OpenFGA) are explicitly out of scope for this effort. They
remain documented as platform-level substitutes or offline-only evidence.

## Current state

| Task | State | What is done | What is left |
| --- | --- | --- | --- |
| 1 | complete on branch | Linux artifacts under `benchmarks/results/linux/`; benchmark review and claims updated; pre-index caveat added | merge PR |
| 2 | complete on branch | real HTTP/MCP/LangChain/OpenAI integrations, real Claude Agent SDK hook contract, container smoke in the blocking CI job, Kubernetes security-context test, `docs/PILOT_GATES.md` | merge PR; pilot sign-off still depends on the environment-specific cluster/load run and the independent review (G9/G14) |
| 3 | complete on branch | libFuzzer targets `fuzz_compile`/`fuzz_builtin` with seeds, blocking `robustness` CI job, nightly `robustness.yml`, 95-test red-team suite, soak harness + pytest wrapper, `docs/ROBUSTNESS.md`; local evidence recorded | merge PR |
| 4 | complete on branch | self-contained `yog-policy` wheel bundling `libyog`/`yog.dll`, CMake install rules, `.github/workflows/release.yml` (multi-OS builds, `SHA256SUMS.txt`, Cosign signing), OTLP/HTTP trace exporter (`/v1/traces`), `TUTORIAL.md`, `COOKBOOK.md`, `MIGRATION.md`, `API_REFERENCE.md`, `CHANGELOG.md` | merge PR; actual PyPI/crates.io/npm publish happens on tag after 1.0 freeze |
| 5 | complete on branch | `EXTERNAL_REVIEW_PACKAGE.md`, `BETA_PROGRAMME.md`, `VERSIONING_AND_DEPRECATION.md`, `ONE_ZERO_FREEZE_CHECKLIST.md` | merge PR stack to `main`; complete external human security review, external beta soak, and `v1.0.0` tag/publish |

External-only blockers that cannot be completed from the repository:

- an independent human security review of the engine;
- real external beta users;
- a live LLM attack-success-rate run (needs an API key and model budget);
- a live OpenFGA server comparison (needs a deployed service).

For each, the repository will contain the reviewer package, programme, runner
and checklist so the external step is a fill-in, not a design exercise.

## Verification commands

Windows local environment used for this work:

```powershell
# C build and tests
cmd /c "call `"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat`" >nul && python -m cmake -S yog -B yog\build -DCMAKE_BUILD_TYPE=Debug && python -m cmake --build yog\build --config Debug --parallel"
Get-ChildItem yog\build\Debug\test_*.exe | ForEach-Object { & $_.FullName }

# Python platform tests against the real engine
$env:YOGC = (Resolve-Path 'yog\build\Debug\yogc.exe').Path
python -m pytest tests\platform -q

# Robustness: red team, soak, and (Windows) a libFuzzer smoke run
python -m pytest tests\security\red_team tests\soak -q
python tests\soak\soak.py --iterations 2000 --threads 4
```

Baseline on 2026-12-01: all C test executables pass; `tests/platform` =
1,272 passed, 3 skipped; red team + soak = 98 passed (95 + 3). Local fuzz
evidence and limits are in `docs/ROBUSTNESS.md` section 5.

Branch note: `feat/robustness-campaigns` also exists in an older worktree at
`1d573a2` and is stale. Task 3 uses `feat/fuzz-redteam-soak`; do not continue on
the old branch.

## Resume instructions

1. `git fetch origin`
2. Check out the highest branch that has an unfinished row in "Current state".
3. Run the verification commands above before changing anything.
4. Update this file and commit it with the task.
5. Push the branch and create the PR against the base shown in "Branch stack".
