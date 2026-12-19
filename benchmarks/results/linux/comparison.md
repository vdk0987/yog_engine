# Fair cross-engine comparison

Generated: 2026-11-30T13:33:23.346556+00:00
Commit: `091f73c656e99c81c8b1fd3607ab87673f7193b5`

Each boundary compares engines that run in the **same language runtime**,
in process. Cells are p50 microseconds with a 95% percentile bootstrap
interval over independent run medians. Every engine returned the expected
decision for every request; a mismatch would have aborted the run.

Corpus profile: `common`. Config: 10 runs x 500 calls after 50 warm-up calls per request.
CPU: pinned to CPU 0.

## Boundary: `python-in-process`

YOG-Python (ctypes) and Casbin both run in CPython. Native runtime: same.

### small

| request | yog-python | casbin |
| --- | ---: | ---: |
| admin allow | 5.9 [5.9, 6.0] | 71.3 [71.1, 71.6] |
| team join allow | 6.0 [6.0, 6.1] | 83.1 [83.0, 83.7] |
| guest default deny | 5.9 [5.8, 5.9] | 108.1 [107.7, 108.6] |
| unmapped deny | 5.9 [5.9, 5.9] | 108.2 [108.0, 108.8] |

Load time (compile / parse / prepare), p50 µs [95% CI]:

| engine | load |
| --- | ---: |
| yog-python | 43.6 [42.8, 44.2] |
| casbin | 803.8 [784.9, 846.5] |

### medium

| request | yog-python | casbin |
| --- | ---: | ---: |
| admin allow | 6.0 [5.9, 6.0] | 71.0 [71.0, 71.3] |
| team join allow | 6.2 [6.2, 6.2] | 82.6 [82.3, 83.7] |
| guest default deny | 5.9 [5.9, 6.0] | 203.0 [202.6, 203.2] |
| unmapped deny | 6.0 [6.0, 6.0] | 204.0 [203.6, 204.8] |

Load time (compile / parse / prepare), p50 µs [95% CI]:

| engine | load |
| --- | ---: |
| yog-python | 812.4 [806.9, 820.5] |
| casbin | 4,084.3 [4,037.8, 4,348.7] |

### large

| request | yog-python | casbin |
| --- | ---: | ---: |
| admin allow | 5.9 [5.9, 5.9] | 70.8 [70.6, 71.3] |
| team join allow | 6.2 [6.1, 6.2] | 84.0 [83.9, 84.6] |
| guest default deny | 6.0 [6.0, 6.0] | 698.3 [695.1, 723.6] |
| unmapped deny | 6.0 [6.0, 6.0] | 698.3 [697.5, 700.4] |

Load time (compile / parse / prepare), p50 µs [95% CI]:

| engine | load |
| --- | ---: |
| yog-python | 32,864.8 [32,795.3, 32,931.7] |
| casbin | 31,175.5 [30,576.3, 32,933.5] |

## Boundary: `rust-in-process`

YOG-Rust (safe wrapper) and the Cedar Rust SDK both run in a Rust process. Native runtime: same.

### small

| request | yog-rust | cedar-rust |
| --- | ---: | ---: |
| admin allow | 0.5 [0.5, 0.5] | 3.8 [3.7, 3.8] |
| team join allow | 0.6 [0.6, 0.7] | 3.5 [3.5, 3.6] |
| guest default deny | 0.6 [0.5, 0.6] | 3.2 [3.2, 3.2] |
| unmapped deny | 0.6 [0.6, 0.6] | 3.2 [3.2, 3.2] |

Load time (compile / parse / prepare), p50 µs [95% CI]:

| engine | load |
| --- | ---: |
| yog-rust | 70.0 [67.5, 73.7] |
| cedar-rust | 1,699.6 [1,669.0, 1,707.6] |

### medium

| request | yog-rust | cedar-rust |
| --- | ---: | ---: |
| admin allow | 0.5 [0.5, 0.5] | 3.8 [3.7, 3.8] |
| team join allow | 0.6 [0.6, 0.7] | 3.5 [3.5, 3.6] |
| guest default deny | 0.6 [0.6, 0.6] | 3.2 [3.2, 3.2] |
| unmapped deny | 0.6 [0.5, 0.6] | 3.2 [3.2, 3.2] |

Load time (compile / parse / prepare), p50 µs [95% CI]:

| engine | load |
| --- | ---: |
| yog-rust | 894.6 [887.4, 910.3] |
| cedar-rust | 5,021.6 [5,009.6, 5,045.7] |

### large

| request | yog-rust | cedar-rust |
| --- | ---: | ---: |
| admin allow | 0.5 [0.5, 0.5] | 3.7 [3.7, 3.8] |
| team join allow | 0.7 [0.7, 0.7] | 3.5 [3.5, 3.6] |
| guest default deny | 0.6 [0.6, 0.6] | 3.2 [3.1, 3.2] |
| unmapped deny | 0.6 [0.6, 0.6] | 3.2 [3.1, 3.3] |

Load time (compile / parse / prepare), p50 µs [95% CI]:

| engine | load |
| --- | ---: |
| yog-rust | 33,794.4 [33,726.0, 33,996.3] |
| cedar-rust | 28,148.7 [28,029.0, 29,126.4] |

## Boundary: `go-in-process`

YOG-Go calls the C ABI via syscall/cgo; OPA is the Go SDK. Both run in a Go process, but only the YOG side pays an FFI boundary. Read the two as bounds, not as a pure engine comparison.

### small

| request | yog-go | opa-go |
| --- | ---: | ---: |
| admin allow | 1.0 [1.0, 1.0] | 33.7 [31.1, 34.1] |
| team join allow | 1.1 [1.1, 1.1] | 26.6 [26.3, 27.5] |
| guest default deny | 1.0 [1.0, 1.0] | 22.1 [21.7, 22.3] |
| unmapped deny | 1.0 [1.0, 1.0] | 22.0 [21.5, 22.7] |

Load time (compile / parse / prepare), p50 µs [95% CI]:

| engine | load |
| --- | ---: |
| yog-go | 99.2 [85.0, 113.2] |
| opa-go | 947.3 [843.7, 1,171.4] |

### medium

| request | yog-go | opa-go |
| --- | ---: | ---: |
| admin allow | 1.0 [1.0, 1.0] | 90.8 [88.6, 92.4] |
| team join allow | 1.1 [1.1, 1.1] | 85.7 [84.6, 87.8] |
| guest default deny | 1.0 [1.0, 1.0] | 79.2 [78.6, 80.6] |
| unmapped deny | 1.0 [1.0, 1.0] | 79.1 [78.6, 80.0] |

Load time (compile / parse / prepare), p50 µs [95% CI]:

| engine | load |
| --- | ---: |
| yog-go | 951.3 [934.3, 1,094.6] |
| opa-go | 995.5 [955.6, 1,109.2] |

### large

| request | yog-go | opa-go |
| --- | ---: | ---: |
| admin allow | 1.0 [1.0, 1.0] | 849.9 [846.8, 858.8] |
| team join allow | 1.2 [1.2, 1.2] | 848.4 [842.1, 857.7] |
| guest default deny | 1.0 [1.0, 1.0] | 836.4 [832.9, 847.5] |
| unmapped deny | 1.0 [1.0, 1.0] | 838.5 [836.4, 844.3] |

Load time (compile / parse / prepare), p50 µs [95% CI]:

| engine | load |
| --- | ---: |
| yog-go | 34,419.7 [34,136.6, 34,720.6] |
| opa-go | 838.4 [822.2, 896.6] |

## Boundary: `c-reference`

YOG's native C harness. This is the engine's best case and is cross-language against every other row; it is context, not fairness evidence.

### small

| request | yog-c |
| --- | ---: |
| admin allow | 0.4 [0.4, 0.4] |
| team join allow | 0.5 [0.5, 0.5] |
| guest default deny | 0.4 [0.4, 0.4] |
| unmapped deny | 0.4 [0.4, 0.4] |

Load time (compile / parse / prepare), p50 µs [95% CI]:

| engine | load |
| --- | ---: |
| yog-c | 36.9 [36.8, 37.3] |

### medium

| request | yog-c |
| --- | ---: |
| admin allow | 0.4 [0.4, 0.4] |
| team join allow | 0.5 [0.5, 0.5] |
| guest default deny | 0.4 [0.4, 0.4] |
| unmapped deny | 0.4 [0.4, 0.4] |

Load time (compile / parse / prepare), p50 µs [95% CI]:

| engine | load |
| --- | ---: |
| yog-c | 829.8 [829.1, 836.2] |

### large

| request | yog-c |
| --- | ---: |
| admin allow | 0.4 [0.4, 0.4] |
| team join allow | 0.6 [0.6, 0.6] |
| guest default deny | 0.5 [0.5, 0.5] |
| unmapped deny | 0.5 [0.5, 0.5] |

Load time (compile / parse / prepare), p50 µs [95% CI]:

| engine | load |
| --- | ---: |
| yog-c | 37,123.6 [37,049.3, 37,502.1] |

## How to read this

- Same-runtime pairs are the evidence. The `c-reference` boundary is the
  C engine's best case and is not a fairness claim.
- The `go-in-process` pair is asymmetric: YOG crosses an FFI boundary and
  OPA does not. Treat the two numbers as bounds on the engine difference.
- The corpus is the feature-matched `common` profile. Casbin cannot express
  the numeric clearance clause; `equivalence.md` records the measured cost
  of that gap on the `full` profile.
- Agreeing on this corpus is evidence, not proof of language equivalence.

## Versions and environment

| item | value |
| --- | --- |
| Python | 3.11.18 |
| Platform | Linux-7.0.0-1020-azure-x86_64-with-glibc2.43 |
| Machine | x86_64 |
| yog | source 091f73c (shared library + bindings) |
| casbin | casbin 1.43.0 |
| opa | Version: 1.22.4 |
| cedar | cedar-policy 4.14.1 (Rust SDK) |
