# Migration Guide

This guide covers upgrading from YOG v1 to v2, and migrating policies from Cedar or OPA/Rego.

## 1. YOG v1 to YOG v2

YOG v2 is the current supported language version (`version 2` header). Key differences from v1:

- **Explicit version header**: Start every v2 policy with `version 2`.
- **Typed `input` declarations**: Declare request inputs (`input arg(text, any)`, `input env(text, any)`, etc.) so `sema` catches typos and type mismatches at compile time.
- **Structured JSON requests**: Use `yog_check_json` / `yogc check --json` / `Yog.check_json()` to pass nested `args`, `env`, `state`, and `now` fields.
- **Obligations and approvals**: `require_approval` and `obligation name(arg, ...)` are first-class policy outcomes.

### Checklist for v1 -> v2

1. Add `version 2` at the top of the policy file.
2. Add `input` declarations for any `arg(...)`, `env(...)`, or `state(...)` lookups.
3. Validate with `yogc validate policy.yog`.
4. Verify equivalence against your golden request set using `python -m yog_platform diff old.yog new.yog requests.json`.

## 2. Migrating from AWS Cedar

`yog_platform` includes an automated Cedar-to-YOG v2 converter:

```bash
python -m yog_platform import-cedar policies.cedar --actions read,write,delete --out policies.yog
```

### Concept Mapping

| Cedar | YOG v2 |
| --- | --- |
| `permit(principal, action, resource)` | `allow action(Principal, Resource): ...` |
| `forbid(principal, action, resource)` | `deny action(Principal, Resource): ...` |
| `principal == User::"alice"` | `Principal == "alice"` |
| `principal in Group::"eng"` | `in_group(Principal, "eng")` via `fact` rules |
| `when { context.env == "prod" }` | `env("env", "prod")` |

Unsupported Cedar constructs fail loudly during conversion rather than silently dropping conditions.

## 3. Migrating from OPA / Rego

| OPA / Rego | YOG v2 |
| --- | --- |
| `default allow = false` | Built-in default-deny |
| `allow if { ... }` | `allow action(Actor, Resource): ...` |
| `deny contains msg if { ... }` | `deny action(Actor, Resource): ...` (precedes `allow`) |
| `input.user` | `Actor` parameter or `arg("user", U)` |
| `data.roles[user]` | `fact role(user, ...)` |
| Bundle tarballs | Ed25519-signed `.yogb` bundles (`yog_platform bundle`) |
