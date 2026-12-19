## What does this change?

<!-- One paragraph. Link the issue, roadmap item or RFC. -->

## Why?

<!-- The problem, not the implementation. -->

## Verification

- [ ] `python -m pytest tests -q` (or the relevant subset) passes
- [ ] C tests pass (`ctest`, or the `test_*.exe` binaries on Windows)
- [ ] New behaviour has a test that fails without this change
- [ ] If the C ABI changed: `python tools/abi_snapshot.py --check` and the
      bindings were updated in the same PR (see `docs/ABI_POLICY.md`)

Paste the commands and the result, not just "tests pass":

```text

```

## Claims

- [ ] Documentation and comments state what is **not** verified as clearly as
      what is (no "production-ready", "proven" or "faster" without evidence)
- [ ] Benchmark numbers name the boundary (cold/load/warm/service), the
      hardware and the commit
- [ ] No secret, token, private key or customer data is included

## Risk

<!-- Fail-open paths, ABI or language changes, performance, rollout. Write "none" if none. -->
