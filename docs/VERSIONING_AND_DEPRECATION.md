# Versioning, Compatibility, and Deprecation Policy

YOG follows **Semantic Versioning 2.0.0** (`MAJOR.MINOR.PATCH`) starting at `1.0.0`.

## 1. Compatibility Surfaces

| Surface | Stability Guarantee |
| --- | --- |
| **C ABI** (`yog/include/api/yog.h`) | Binary and source compatible within a `MAJOR` version. Structs (`YogError`, `YogResult`, `YogLimits`) only add fields in a new `MAJOR` or behind versioned opt-in APIs. |
| **Policy Language** (`version 2`) | Existing valid `version 2` policies continue to compile with identical semantics across `1.x` releases. |
| **HTTP Sidecar API** (`/v1/*`) | Additive JSON fields may be introduced in `1.x`; existing request/response fields and status codes remain stable. |
| **Bindings** (`yog-policy`, `yog` crate, `yog-engine-wasm`) | Public classes/functions remain backwards compatible within `1.x`. |
| **CLI** (`yogc`, `yog_platform`) | Exit codes and `--json` output schemas remain stable within `1.x`. |

## 2. Deprecation Policy

1. **Notice**: Any feature, flag, or API scheduled for removal is marked deprecated in release notes (`CHANGELOG.md`), documentation, and (where applicable) runtime warnings for at least **one `MINOR` release** and **90 days** before removal.
2. **Migration path**: Every deprecation notice must link to the replacement API or migration step in [MIGRATION.md](MIGRATION.md).
3. **Removal**: Deprecated items are only removed in a `MAJOR` release (`2.0.0`, etc.).
4. **Security exceptions**: If an API or default behavior poses a security vulnerability (e.g., a fail-open edge case), it may be hardened in a `PATCH` release with an explicit advisory.

## 3. Release Cadence

- **Patch releases (`1.0.x`)**: Security fixes and bug fixes; no breaking changes.
- **Minor releases (`1.x.0`)**: Backwards-compatible features, new builtins, and adapter improvements.
- **Major releases (`x.0.0`)**: Breaking ABI, language, or HTTP `/v2/*` changes.
