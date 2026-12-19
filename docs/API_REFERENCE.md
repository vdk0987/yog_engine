# YOG API Reference

## 1. C ABI (`yog/include/api/yog.h`)

The C library (`libyog`) exposes a stable, thread-safe policy evaluation ABI:

- `const char *yog_version(void)` — library version string (`1.0.0`).
- `YogPolicy *yog_compile(const char *source, size_t len, YogError *err)` — compile a policy from UTF-8 source. Returns `NULL` and populates `err` on syntax/semantic errors.
- `void yog_free(YogPolicy *policy)` — free a compiled policy.
- `int yog_policy_version(const YogPolicy *policy)` — language version (`1` or `2`).
- `int yog_set_limits(YogPolicy *policy, const YogLimits *limits)` — configure `max_steps`, `max_depth`, `max_solutions`, `max_millis`, `max_memory`.
- `int yog_check(const YogPolicy *policy, const char *actor, const char *action, const char *resource, YogResult *out, YogError *err)` — evaluate a triple.
- `int yog_check_json(const YogPolicy *policy, const char *json, size_t len, YogResult *out, YogError *err)` — evaluate a structured JSON request.
- `void yog_result_free(YogResult *res)` — free result strings and obligations.

Decisions in `YogResult.decision`: `YOG_ALLOW` (`0`), `YOG_DENY` (`1`), `YOG_REQUIRE_APPROVAL` (`2`).

## 2. Python Binding (`yog-policy`)

```python
from yog import Yog, ALLOW, DENY, REQUIRE_APPROVAL

policy = Yog(source_text)
policy.set_limits(max_steps=10_000, max_millis=50)
decision = policy.check("alice", "read_file", "/workspace/a.txt")
result = policy.check_json({"actor": "alice", "action": "read_file", "resource": "/workspace/a.txt"})
```

## 3. Rust Crate (`yog`)

Located in `bindings/rust`:

```rust
let policy = yog::Policy::compile(source)?;
let result = policy.check("alice", "read_file", "/workspace/a.txt")?;
```

## 4. WebAssembly (`yog-engine-wasm`)

Located in `bindings/wasm`:

```javascript
import { loadYog } from "yog-engine-wasm";
const yog = await loadYog();
const policy = yog.compile(source);
const result = policy.checkJson({ actor: "alice", action: "read_file", resource: "/workspace/a.txt" });
policy.free();
```

## 5. HTTP Sidecar (`yog_platform serve`)

| Endpoint | Method | Description |
| --- | --- | --- |
| `/healthz` | `GET` | Liveness probe (`{"ok": true}`) |
| `/v1/check` | `POST` | Evaluate a JSON request; returns `decision`, `reason`, `obligations`, `policy_hash`, `request_hash`, `cached` |
| `/v1/policy` | `GET` | Current loaded `policy_hash`, `policy_version`, `loaded_at` |
| `/v1/reload` | `POST` | Verify, self-test, and atomically swap a signed bundle (`{"bundle": ...}`) |
| `/metrics` | `GET` | Prometheus text metrics (`yog_requests_total`, `yog_decisions_*_total`, `yog_decision_seconds_*`) |

### OpenTelemetry Export

Pass `--otlp-endpoint http://collector:4318` to `yog_platform serve` to export:

- **Metrics** to `<endpoint>/v1/metrics` (`yog.decisions`, `yog.events`, `yog.decision.duration`)
- **Traces** to `<endpoint>/v1/traces` (`yog.check` spans with `yog.decision`, `yog.policy_hash`, `yog.cached`, `yog.shadow`, `http.status_code`)
