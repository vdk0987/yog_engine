# OpenFGA Equivalence & Stress Benchmarks

Generated 2026-11-30T13:36:35+00:00.
Platform: `Linux-7.0.0-1020-azure-x86_64-with-glibc2.43`; Python `3.11.18`; commit `091f73c656e99c81c8b1fd3607ab87673f7193b5`.

## OpenFGA (`common` corpus, local tuple-graph evaluator)

Total checked: **900**, mismatches: **0**.

| Size | Checked | Mismatches |
| --- | ---: | ---: |
| small | 300 | 0 |
| medium | 300 | 0 |
| large | 300 | 0 |

## Concurrent Throughput (`ReferencePDP`)

| Threads | Calls | Throughput (ops/s) | p50 (µs) | p95 (µs) | p99 (µs) | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 500 | 40762.8 | 21.6 | 29.59 | 86.76 | 0 |
| 2 | 1000 | 44545.4 | 20.28 | 26.74 | 84.03 | 0 |
| 4 | 2000 | 44698.2 | 20.19 | 26.06 | 85.49 | 0 |
| 8 | 4000 | 42631.6 | 20.4 | 27.41 | 69.85 | 0 |

## Memory Ceiling (2,000 facts)

- Decision: `ALLOW`
- Peak traced Python heap: **2850.4 KiB**
- `yogc validate` passed: `True`
