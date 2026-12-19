# Fuzz targets and corpus

Two libFuzzer targets cover the two trust boundaries:

| Target | Input | What it exercises |
| --- | --- | --- |
| `fuzz_compile` | first byte even: policy text; odd: JSON request | lexer, parser, semantic analysis, IR build, unification, JSON reader, typed flattening, the whole evaluation pipeline |
| `fuzz_builtin` | first byte selects the built-in, rest split into arguments | `matches`, `glob`, `under`, `starts_with`, `ends_with`, `contains`, `cidr`, `in`, including over-limit and wrong-kind paths |

`test_fuzz_smoke` is the deterministic ctest smoke run; it is not a campaign.

## Running locally (Clang, Linux/macOS)

```sh
CC=clang cmake -S yog -B yog/build-fuzz \
  -DYOG_FUZZ=ON -DYOG_SANITIZE=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build yog/build-fuzz --parallel

# first directory is the writable corpus, the rest are read-only seeds
mkdir -p fuzz-corpus
./yog/build-fuzz/fuzz_compile fuzz-corpus yog/tests/fuzz/seeds/compile \
  -max_total_time=120 -timeout=10 -rss_limit_mb=2048
./yog/build-fuzz/fuzz_builtin fuzz-corpus yog/tests/fuzz/seeds/compile \
  -max_total_time=60 -timeout=10 -rss_limit_mb=2048
```

Pass the seed directory as the *first* argument only if you do not mind libFuzzer
writing thousands of generated units into the tracked tree.

Any input that crashes, hangs, leaks or trips ASan/UBSan is a security bug:
policies and requests are untrusted input.  Keep the reproducer under the
`artifact_prefix` directory and add it to `seeds/` only after it is fixed, so
the regression is replayed on every run.

## Corpus

`seeds/compile/` holds the five curated inputs; it is a read-only seed corpus.
`*.yog` files start with `v` (even) and take the policy path; `*.json` files
start with `{` (odd) and take the request path. libFuzzer grows the corpus in
the writable directory you pass as its first argument (`fuzz-corpus/`, which is
gitignored). Generated units stay local; a reproducer is committed to `seeds/`
only after the bug is fixed.

The blocking `robustness` CI job runs each target for `YOG_FUZZ_SECONDS`
(default 60) on every pull request. The scheduled `robustness` workflow runs
the same targets for ten minutes per target nightly. Neither job is evidence of
exhaustive verification; report the run time and the corpus size with any
claim, as `docs/ROBUSTNESS.md` requires.
