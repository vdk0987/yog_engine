# Release Dry Run — 2026-12-07

**Purpose:** execute the packaging path in `.github/workflows/release.yml`
before the `v1.0.0` tag, so a failure is found in a dry run rather than in the
release.
**Tree tested:** the 1.0 candidate, `feat/b3-2-version-freeze` @ `7cfce2d`
(version `1.0.0` everywhere).
**Result:** the Windows slice of the workflow passes end to end — Release
build, C tests, self-contained wheel, native archive and `SHA256SUMS.txt`. The
Linux, macOS, WASM, Cosign and `gh release create` steps still need the real
workflow run (see "What this dry run does not cover").

## Why the workflow was run locally

`release.yml` supports `workflow_dispatch`, but the GitHub token available to
this session can read Actions and write contents/PRs, not dispatch workflows:

```
POST /actions/workflows/release.yml/dispatches
403 Resource not accessible by personal access token
```

A person with `Actions: write` (or the GitHub UI) must run it on the final
commit. The local run below mirrors the workflow's steps on Windows so the
packaging logic itself is verified now.

## Environment

| Item | Value |
| --- | --- |
| OS | Windows 11 (win32) |
| Compiler | MSVC Visual Studio 2022, Release |
| CMake | 4.4.4 |
| Python | 3.14.7 (build), 3.14.7 (install smoke test) |
| Engine | `yogc 1.0.0` |

## Steps and results

The commands mirror `build-native` for `windows-x86_64`.

```powershell
cmake -S yog -B yog/build-release -DCMAKE_BUILD_TYPE=Release
cmake --build yog/build-release --config Release --parallel

# C tests (the workflow uses ctest; on Windows each executable was run)
Get-ChildItem yog/build-release/Release/test_*.exe | ForEach-Object { & $_.FullName }

# self-contained wheel (setup.py builds yog_shared and bundles it)
python -m pip wheel --no-build-isolation --no-deps -w dist/wheels bindings/python

# native archive
mkdir dist/yog-windows-x86_64
copy yog/build-release/Release/yogc.exe, yog.dll, yog/include/api/yog.h, LICENSE
Compress-Archive dist/yog-windows-x86_64/* dist/yog-windows-x86_64.zip

# checksums (the workflow hashes the uploaded artefacts)
sha256sum dist/*.zip dist/wheels/*.whl > dist/SHA256SUMS.txt
```

### C tests

All 11 executables pass in Release:

| Executable | Result |
| --- | --- |
| `test_api` | PASS (34 checks) |
| `test_builtin` | PASS (138 checks) |
| `test_fuzz_smoke` | PASS (7,325 checks) |
| `test_ir` | PASS (31 checks) |
| `test_json` | PASS (161 checks) |
| `test_lexer` | 30,890 checks, 0 failed |
| `test_parser` | PASS (40 checks) |
| `test_security` | PASS (129 checks) |
| `test_sema` | PASS (27 checks) |
| `test_v2` | PASS (133 checks) |
| `test_vm` | PASS (46 checks) |

`yogc --version` reports `yogc 1.0.0`.

### Artefacts

| Artefact | Size | SHA-256 |
| --- | ---: | --- |
| `yog_policy-1.0.0-py3-none-win_amd64.whl` | 60,486 B | `448f7bf865c0a9de9a61c206e665fe293fa35c2387004db2d81dc3f8918b91cd` |
| `yog-windows-x86_64.zip` | 116,689 B | `550b5162e477d06b9971f6a7b5c25256b650ef0a33a114f9171df10efd7d90a2` |

`SHA256SUMS.txt`:

```
448f7bf865c0a9de9a61c206e665fe293fa35c2387004db2d81dc3f8918b91cd  yog_policy-1.0.0-py3-none-win_amd64.whl
550b5162e477d06b9971f6a7b5c25256b650ef0a33a114f9171df10efd7d90a2  yog-windows-x86_64.zip
```

Hashes change on any rebuild; they are recorded as evidence of this run, not as
release values.

### Native archive contents

```
LICENSE
yog.h
yog.dll
yogc.exe
```

The archive is self-contained: `yogc.exe` runs without the source tree and the
header matches the shared library (both from the same commit).

### Wheel is self-contained

```
yog/__init__.py
yog/yog.dll
yog_policy-1.0.0.dist-info/{METADATA,WHEEL,top_level.txt,RECORD}
```

Installed into a clean virtual environment, with no source checkout on
`sys.path`:

```
library_version 1.0.0
allow: ALLOW deny: DENY
```

The wheel bundles the same `yog.dll` the C tests use; the Python import does not
fall back to a build directory.

## What this dry run does not cover

| Step | Why | Owner |
| --- | --- | --- |
| `linux-x86_64` build + `.tar.gz` | needs a Linux runner | `workflow_dispatch` |
| `macos-arm64` build + `.tar.gz` | needs a macOS runner | `workflow_dispatch` |
| WASM build in the Emscripten container | needs Docker/Emscripten | `workflow_dispatch` |
| Rust `cargo package --list` | not run locally | CI |
| Cosign keyless signing | only runs on a `refs/tags/v*` push | tag |
| `gh release create` | only runs on a tag | tag |
| PyPI / crates.io / npm publish | not in `release.yml`; needs tokens | manual |

To run the matrix now, on the final commit:

```sh
gh workflow run release.yml --ref main
gh run watch
gh run download <run-id> -n yog-release-signed -D dist
sha256sum -c dist/SHA256SUMS.txt
```

or **Actions → release → Run workflow** in the GitHub UI.

The dispatch run produces unsigned checksums and a workflow artifact; it does
**not** create a GitHub Release or sign anything. Those happen only when the
`v1.0.0` tag is pushed, which stays gated on issue #38 and the external review.

## macOS Intel decision

**1.0 ships `macos-arm64` only.** The release matrix has no `macos-x86_64` row.

Rationale:

- `macos-latest` is arm64, and GitHub's Intel macOS runners (`macos-13`) are on
  a retirement path; pinning 1.0 to them would add a runner that can disappear.
- A universal binary needs a second build, `lipo`, and a separate signing and
  notarisation path; none of that is tested today.
- Intel Mac users can build from source with the documented commands
  (`docs/TUTORIAL.md`, `yog/README.md`). That path is supported but is **not**
  release-tested or covered by a published artefact.

Revisit if there is real Intel demand or a maintained Intel runner. Until then,
the README's platform statement and this decision are the source of truth.

## Release checklist mapping

| `ONE_ZERO_FREEZE_CHECKLIST.md` item | State after this run |
| --- | --- |
| Multi-OS archives, wheels, WASM tarball | Windows verified locally; others pending dispatch |
| `SHA256SUMS.txt` present | verified locally |
| Cosign `.sig` / `.pem` | pending tag |
| Signed `v1.0.0` tag | still gated (issue #38, external review) |
