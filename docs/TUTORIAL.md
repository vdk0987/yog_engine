# YOG Tutorial

This tutorial walks through writing your first YOG policy, evaluating it with `yogc` and the Python binding, signing a policy bundle, and running the HTTP sidecar.

## 1. Install or Build YOG

### Python wheel (self-contained)

```bash
pip install bindings/python
```

The wheel builds and bundles `libyog` (`yog.dll` on Windows, `libyog.so` on Linux, `libyog.dylib` on macOS).

### C engine (`yogc` + `libyog`)

```bash
cmake -S yog -B yog/build-release -DCMAKE_BUILD_TYPE=Release
cmake --build yog/build-release --config Release --parallel
```

## 2. Write Your First Policy

Create `policy.yog`:

```yog
version 2
input arg(text, any)

fact role(alice, engineer)
fact role(bob, admin)

allow run_tool(User, "read_file"):
    role(User, engineer)
    arg("input.path", Path)
    under(Path, "/workspace")
    obligation max_output_bytes(4096)

allow run_tool(User, _Tool):
    role(User, admin)

require_approval run_tool(User, "deploy"):
    role(User, engineer)
```

YOG is **default-deny**: any request that does not match an `allow` or `require_approval` clause returns `DENY`.

## 3. Validate and Query with `yogc`

```bash
yogc validate policy.yog
yogc check policy.yog alice run_tool read_file --json '{"args":{"input":{"path":"/workspace/readme.md"}}}'
```

Expected decision: `ALLOW` with `max_output_bytes(4096)` obligation. Querying `/etc/passwd` returns `DENY`.

## 4. Evaluate In-Process from Python

```python
from yog import Yog

with open("policy.yog", encoding="utf-8") as f:
    policy = Yog(f.read())

res = policy.check_json({
    "actor": "alice",
    "action": "run_tool",
    "resource": "read_file",
    "args": {"input": {"path": "/workspace/readme.md"}},
})
print(res.decision, res.obligations)
```

## 5. Sign a Bundle and Run the Sidecar

In production, policies are distributed as Ed25519-signed bundles:

```bash
python -m yog_platform bundle keygen --out keys --key-id main
python -m yog_platform bundle build --dir policy_dir --version 1 --key keys/main.secret --key-id main --out current.yogb
python -m yog_platform serve --yogc yog/build-release/yogc --bundle current.yogb --pub main:keys/main.public --audit audit.log
```

Test the running sidecar:

```bash
curl -s http://127.0.0.1:8787/healthz
curl -s -X POST http://127.0.0.1:8787/v1/check \
  -H "Content-Type: application/json" \
  -d '{"actor":"alice","action":"run_tool","resource":"read_file","args":{"input":{"path":"/workspace/a.txt"}}}'
```

See [COOKBOOK.md](COOKBOOK.md) for common policy patterns and [OPERATIONS.md](OPERATIONS.md) for deployment and telemetry.
