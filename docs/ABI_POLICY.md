# C ABI Freeze Policy (1.0)

`yog/include/api/yog.h` is the only header embedders include. This document
records what the 1.0 release freezes, how the freeze is enforced, and what a
deliberate change requires. The versioning rules themselves are in
[`VERSIONING_AND_DEPRECATION.md`](VERSIONING_AND_DEPRECATION.md).

## What is frozen

| Surface | Frozen at 1.0 | Evidence |
| --- | --- | --- |
| Enum values | `YogDecision` (`ALLOW=0`, `DENY=1`, `REQUIRE_APPROVAL=2`) and `YogObligationArgKind` | `abi/yog-1.0.json`, `tests/test_abi.py` |
| Structs allocated by callers | `YogError`, `YogLimits`, `YogObligation`, `YogObligationArg`, `YogResult` | manifest + `yog/tests/api/test_v2.c` sizes/offsets |
| Opaque types | `Yog`, `YogModule` | manifest |
| Exported functions | the 15 `yog_*` functions in the header | manifest + `test_shared_library_exports_every_frozen_function` |
| Result layout | 64-bit sizes and offsets asserted on every CI platform | `yog/tests/api/test_v2.c::test_result_layout_matches_the_bindings` |

The manifest `abi/yog-1.0.json` is generated from the header by
`tools/abi_snapshot.py`. It is the machine-readable form of this table.

## What is not frozen

- Internal symbols (`yog_lexer_*`, `yog_parser_*`, `yog_vm_*`, …). They are
  implementation details and may change in any release.
- The macros `YOG_VERSION_*`. They change with every release by design;
  `tests/test_versions.py` keeps them consistent with the package manifests.
- Behaviour of a policy: the language and decision semantics are frozen by
  `docs/SPEC.md`, not by the C ABI.
- The HTTP sidecar (`/v1/*`) and CLI output have their own compatibility rules
  in `VERSIONING_AND_DEPRECATION.md`.

## Rules for 1.x

1. **No removals or renames.** An exported function may not be removed, renamed
   or change its signature.
2. **No layout changes.** Fields may not be added, removed, reordered or
   retyped in a struct callers allocate, because callers size the struct. (This
   is stricter than "append at the end": appending still breaks a caller that
   compiled against the old header.)
3. **No enum renumbering.** Values are part of the binary contract.
4. **Additions need a decision.** A new exported function is backward compatible
   for old callers, but it changes the manifest. Add it in a `MINOR` release,
   regenerate the manifest, and update every binding in the same change.
5. **Breaking changes wait for `2.0.0`.** They also need the deprecation window
   in `VERSIONING_AND_DEPRECATION.md`.

## How to change the ABI

```sh
# 1. edit yog/include/api/yog.h
# 2. update the bindings that mirror the structs/enums by hand:
#    bindings/python/yog/__init__.py, bindings/rust/src/lib.rs,
#    bindings/wasm, benchmarks/adapters/yog_go/
# 3. regenerate and review the manifest
python tools/abi_snapshot.py --update
git diff abi/yog-1.0.json
# 4. document the change in CHANGELOG.md and bump the version per policy
python tools/abi_snapshot.py --check
python -m pytest tests/test_abi.py -q
```

A change that only touches the version macros must **not** change the manifest;
if `--check` fails for a version-only bump, the parser or the header is wrong.

## How the freeze is enforced

- `tools/abi_snapshot.py --check` runs in the `Python reference tests` CI job.
  It fails when the header and manifest differ.
- `tests/test_abi.py` asserts the manifest equals the header, pins the frozen
  surface explicitly, and (when a shared library is built) checks every frozen
  function resolves with `ctypes`.
- `yog/tests/api/test_v2.c` asserts the 64-bit struct sizes and offsets on
  Linux, Windows and macOS.
- The bindings job builds and tests the Python, Rust and WASM consumers against
  the same library.

If CI fails here, do not "fix" it by regenerating the manifest without deciding
whether the change is allowed. Read the rules above first.
