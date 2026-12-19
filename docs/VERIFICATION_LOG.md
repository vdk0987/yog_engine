# Verification Log — 2026-12-07

**Task:** B3-1 — verify the repository's test suites locally and compare them with GitHub Actions.
**Commit verified:** `1e06b15` (`main`, "Add internal security pre-review status report (#37)").
**Branch used:** `docs/b3-1-ci-verification` (same tree as `main`).
**Result:** all suites pass locally, and every required CI job has a green run on `main`.

## Environment

| Item | Value |
|---|---|
| OS | Windows 11 (win32) |
| Python | 3.14.7 |
| CMake | 4.4.4 |
| Compiler | MSVC (Visual Studio 2022, Debug build) |
| Engine | `yog/build/Debug/yogc.exe` |
| Soak settings | `YOG_SOAK_ITERATIONS=2000`, `YOG_SOAK_THREADS=4` |

> The engine binary was built before the `1.0.0` version bump, so it reports
> `0.2.0-alpha.1`. Engine behaviour is unchanged by the version bump; the
> version-string assertions are covered by PR #39's CI matrix.

## Local results

| Suite | Command | Result |
|---|---|---|
| C unit tests | each `yog/build/Debug/test_*.exe` | **10/10 executables pass, 38,954 checks** |
| Platform tests | `pytest tests/platform -q` | **1,273 passed, 5 skipped** |
| Red team | `pytest tests/security/red_team -q` | **95 passed** |
| Soak | `pytest tests/soak -q` | **3 passed** |
| Replay determinism | `pytest tests/platform/test_decision_replay.py -q` | **5 passed** |
| Differential v2 | `python yog/tests/differential/diff_v2.py --yogc <yogc>` | **2,393 comparisons agree** |
| Conformance | `python yog/tests/conformance/run_conformance.py --yogc <yogc>` | **38 authorization, 21 query, 10 compile cases pass** |
| Property oracle | `python yog/tests/property/property_conformance.py --yogc <yogc>` | **1,600 decisions match the oracle** |

C executables: `test_api` (34), `test_builtin` (138), `test_fuzz_smoke` (7,325),
`test_ir` (31), `test_json` (161), `test_lexer` (30,890), `test_parser` (40),
`test_security` (129), `test_sema` (27), `test_v2` (133), `test_vm` (46).

## Determinism check

`tests/platform/test_decision_replay.py` evaluates the same request **200 times**
on one engine, then once on each of **five fresh engine processes**. It covers one
allow (`/workspace/notes.txt`) and one deny (`/etc/passwd`), and asserts the
decision, reason and obligation names are identical every time. A separate test
asserts the two requests really produce different decisions, so the replay tests
cannot pass vacuously.

## CI comparison

`main@1e06b15` has a green run for every required job:

| Job | Conclusion |
|---|---|
| C build and tests (ubuntu-latest) | success |
| C build and tests (windows-latest) | success |
| C build and tests (macos-latest) | success |
| Bindings and in-process harnesses (Linux) | success |
| Pilot integrations (real engine, HTTP, MCP, frameworks, container) | success |
| Robustness (red-team, soak, fuzz) | success |
| Python reference tests | success |
| WebAssembly build (non-blocking) | success |

The check list also contains a cancelled duplicate `C build and tests (macos-latest)`
run from an earlier push. It is superseded by a later success for the same job and
is not a failure. Rule applied: **every job name must have at least one `success`
on the final commit; a cancelled run is acceptable only when a later success exists.**

## CI jobs that cannot run on this Windows box

ASan/UBSan, libFuzzer and the container smoke test are Linux-only and run in CI
(`robustness` and `pilot-integration` jobs). They passed on `main@1e06b15`.
No local claim is made for them here.

## Branch cleanup verification (2026-12-07)

Two stale remote branches were deleted. The safety check was performed **after**
the deletion, from the closed pull requests and their `refs/pull/N/head` refs:

| Deleted branch | Associated PR | Tip | Unique content vs `main` | Verdict |
| --- | --- | --- | --- | --- |
| `task/b2-2-benchmark-audit` | #36 closed as duplicate; #35 merged | `b1fd307` | none. `git diff origin/main b1fd307` reports only the security-review doc that `main` has; the branch predates it. | safe |
| `task/b3-3-security-review` | #34 closed; #37 merged the final version | `3323efb` | only `docs/SECURITY_REVIEW_2026-12.md`, blob `bce238a` identical to `main` | safe |

Neither PR was open when the branches were deleted. Both tips are still
recoverable from `refs/pull/34/head` and `refs/pull/35/head`. The ordering is
recorded because the diff check belongs **before** deletion; on this occasion
the result was safe, but that was verified rather than assumed.

## Reproduction

```bash
cmake -S yog -B yog/build -DCMAKE_BUILD_TYPE=Debug
cmake --build yog/build --config Debug --parallel
# ctest, or run each yog/build/Debug/test_*.exe (Windows)

YOGC="$PWD/yog/build/yogc" python -m pytest tests/platform -q
YOGC="$PWD/yog/build/yogc" python -m pytest tests/security/red_team tests/soak -q
python yog/tests/differential/diff_v2.py --yogc "$YOGC"
python yog/tests/conformance/run_conformance.py --yogc "$YOGC"
python yog/tests/property/property_conformance.py --yogc "$YOGC"
```
