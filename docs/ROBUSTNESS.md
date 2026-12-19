# Robustness campaigns: fuzzing, red team and soak

Status: **bounded campaigns wired into CI.** The fuzz targets build on every
pull request, the red-team suite runs against the real C engine, and a soak run
checks decision stability, audit integrity and memory growth. None of this is a
proof, and the limits are stated at the end.

Last evidence update: 2026-12-01.

## 1. What runs where

| Campaign | Command | Blocking | Cadence |
| --- | --- | --- | --- |
| Deterministic fuzz smoke | `ctest -R test_fuzz_smoke` | yes | every push |
| libFuzzer, compile + JSON | `fuzz_compile seeds/compile -max_total_time=N` | yes (30 s PR, 60 s other) | every push |
| libFuzzer, built-ins | `fuzz_builtin seeds/compile -max_total_time=N` | yes (30 s PR, 60 s other) | every push |
| Red team | `pytest tests/security/red_team -q` | yes | every push |
| Soak (short) | `pytest tests/soak -q` (2,000 decisions in CI) | yes | every push |
| Fuzz campaign (long) | `.github/workflows/robustness.yml` | no | nightly, 600 s per target |
| Soak (long) | `tests/soak/soak.py --iterations 20000 --threads 8` | no | nightly |

The blocking job is `robustness` in `.github/workflows/ci.yml`. The scheduled
workflow is `.github/workflows/robustness.yml`; it can also be started by hand
with `fuzz_seconds` and `soak_iterations` inputs.

## 2. Fuzz targets

`yog/tests/fuzz/fuzz_compile.c` feeds untrusted bytes to the lexer, parser,
semantic analyser, IR builder, unifier, JSON reader and evaluator. The first
byte picks a policy (even) or a JSON request against a fixed policy (odd); a
JSON failure must never look like an allow.

`yog/tests/fuzz/fuzz_builtin.c` drives the string primitives directly:
`matches`, `glob`, `under`, `starts_with`, `ends_with`, `contains`, `cidr` and
`in`. It deliberately exceeds the documented size limits and supplies wrong
argument kinds so the rejection paths run too.

Build and run locally (Clang only):

```sh
CC=clang cmake -S yog -B yog/build-fuzz \
  -DYOG_FUZZ=ON -DYOG_SANITIZE=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build yog/build-fuzz --target fuzz_compile fuzz_builtin --parallel

./yog/build-fuzz/fuzz_compile fuzz-corpus yog/tests/fuzz/seeds/compile \
  -max_total_time=120 -timeout=10 -rss_limit_mb=2048
./yog/build-fuzz/fuzz_builtin fuzz-corpus yog/tests/fuzz/seeds/compile \
  -max_total_time=120 -timeout=10 -rss_limit_mb=2048
```

The first directory is the writable corpus, so generated units never touch the
tracked tree; `fuzz-corpus/` is gitignored.

The seed corpus is five curated inputs. `*.yog` files start with `v` (even) and
take the policy path; `*.json` files start with `{` (odd) and take the request
path. Generated corpora are not committed; a reproducer is committed to
`seeds/` only after the bug is fixed, so it becomes a permanent regression.

## 3. Red-team suite

`tests/security/red_team/` has 95 tests and uses the real `yogc`. It is written
from the attacker's side; a pass means the gateway refused or the forged value
never became a trusted fact.

| File | Attacks |
| --- | --- |
| `test_bypass.py` | forged actor/env/state/clock, argument-name smuggling (`sql.parsed`, dotted keys), fact-shaped tool names, path traversal and normalisation, quoting-hidden shell commands, stacked/destructive SQL, private/plaintext HTTP, privileged Kubernetes workloads, policy exceptions, malformed policy responses, unknown obligations, unwritable audit, downstream failure, shadow mode |
| `test_approval_replay.py` | token replay, argument and tool TOCTOU, forged approver/MAC, malformed tokens, expiry, approver allow-list, policy-hash change, concurrent use of one token, request-hash scope |
| `test_audit_tamper.py` | field edit, record deletion, reordering, forged append, tail truncation, reopening a damaged log, malformed lines, audit failure refusing an allowed call, raw-argument privacy |
| `test_poisoned_context.py` | tainted context gating risky tools, per-agent taint, human clear, poisoned output treated as data, truncation obligation, untrusted marking, taint only after output reaches the agent, no-approval and ask-user paths, forged `decision` in arguments |
| `test_bundle_tamper.py` | policy-file edit, manifest edit, unknown key id, attacker key under a trusted id, malformed/wrong-length signatures, expiry, downgrade, unsupported language version, extra files, missing entry point |
| `test_sidecar_faults.py` | malformed and oversized bodies, response/decision injection, tampered reload, path traversal on reload, unknown paths, metrics not leaking arguments |

The suite complements, rather than replaces, `tests/platform`: those tests
describe intended behaviour, these try to violate it.

## 4. Soak harness

`tests/soak/soak.py` runs a fixed mix of allowed, denied and
approval-required calls through the gateway and the real engine, with extractor
facts and obligations. It checks:

- every decision matches its expected status (`ok`, `denied`,
  `approval_required`);
- only allowed calls reach the downstream function;
- the hash-chained audit log verifies with the exact expected record count
  (one gateway record per call, plus one obligation record per allowed call);
- resident memory growth stays under a threshold (default 96 MiB) after
  warm-up;
- p50/p95/p99 latency are reported for the run, not for marketing.

```sh
python tests/soak/soak.py --iterations 20000 --threads 8 --json soak-report.json
```

The pytest wrapper (`tests/soak/test_soak.py`) defaults to 300 decisions and
uses `YOG_SOAK_ITERATIONS` / `YOG_SOAK_THREADS` in CI. The harness also has a
self-test that corrupts the audit log and requires the run to report failure,
so a green soak is not vacuous.

## 5. Local evidence (2026-12-01)

Authoring host: Windows 11, MSVC Debug engine for the pytest/soak runs; Clang
22.1.5 with ASan + UBSan for the fuzz runs. This is pre-merge evidence, not a
substitute for the Linux CI job.

| Run | Result |
| --- | --- |
| `fuzz_compile` + seeds, 31 s | 151,839 executions, 0 crashes/hangs/sanitizer findings |
| `fuzz_builtin` + seeds, 31 s | 264,510 executions, 0 crashes/hangs/sanitizer findings |
| Red team + soak pytest | 98 passed (95 red-team + 3 soak) |
| `soak.py --iterations 2000 --threads 4` | 2,000 decisions in 3.32 s; p50 5.24 ms, p99 11.58 ms; RSS growth 0.53 MiB; 2,691 audit records verified; 0 mismatches |

The nightly workflow is where a longer campaign is recorded; check the Actions
run history for the current numbers rather than assuming these are current.

### Windows re-run (2026-12-07)

`docs/VERIFICATION_LOG.md` records a full local re-run on Windows 11 with the
Debug engine: **95 red-team tests** and **3 soak tests** pass, the soak used
`YOG_SOAK_ITERATIONS=2000` / `YOG_SOAK_THREADS=4`, and the C executables pass.
This is a local Windows data point, not a nightly campaign.

The nightly soak currently has a **Linux leg only**; Windows soak evidence is
local. Adding a Windows matrix leg is tracked in issue #44. The fuzz campaigns
are still bounded (30–60 s per PR, 10 min nightly per target) with no continuous
corpus; issue #46 tracks ClusterFuzzLite/OSS-Fuzz and longer nightly budgets.

## 6. Triage

1. A fuzz finding is a security bug: policies and requests are untrusted.
2. Keep the reproducer. Reproduce with the same sanitizer build, then minimise
   (`-minimize_crash=1`) before changing code.
3. Fix the cause, not the symptom. A new size check or a fail-closed branch
   needs a C unit test, and the reproducer goes into `seeds/` after the fix.
4. A red-team failure is a release blocker even when the policy could be
   configured to avoid it; the gateway must fail closed by default.
5. A soak failure is either a correctness regression (decision mismatch), an
   audit regression, or a memory regression. Record which one in the PR.
6. Never lower a threshold or delete a case to make a run green. If a limit is
   wrong, explain why in the PR and in this file.

## 7. Limits and assumptions

- **No exhaustive verification.** A green campaign says these tools found
  nothing in the inputs and time they ran. It does not prove absence of bugs.
- **No OSS-Fuzz / continuous fuzzing.** Campaigns are bounded (30-60 s per PR,
  10 min nightly per target). Corpus growth is not shared across runs.
- **No formal proof.** The decision core has differential and property tests,
  not a machine-checked proof.
- **`under` is lexical.** It normalises `.` and `..` but does not percent-decode
  or resolve symbolic links. A tool that decodes percent escapes or follows
  links must canonicalise before calling the gateway; the red-team suite pins
  this contract in `test_percent_encoded_segments_are_literal_path_data`.
- **In-process guards are bypassable by agent code.** The gateway/sidecar is the
  enforcement point; the in-process adapters are for visibility and defence in
  depth.
- **Taint is host-side.** `yog_platform` tracks context taint; there is no VM
  history buffer or native temporal operator (outside this effort's scope).
- **No live-model ASR.** The red team is deterministic. Attack-success rate
  against a live LLM needs a model budget and is reported separately in
  `docs/AGENT_SECURITY_REPORT.md`.
- **No multi-node soak.** The soak covers one process and one engine. Replica
  behaviour, network partitions and registry failover are covered by
  `tests/platform` and the pilot checklist, not by this harness.
