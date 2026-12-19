# Quickstart (about 10 minutes)

This gets you from a checkout to a real `ALLOW` and `DENY` from the C engine,
then shows the enforcement point that applies the decision. It does not need
network access or a package index.

## 0. Requirements

- A C11 compiler and CMake 3.16+.
- Python 3.10+ (3.11+ recommended).
- Windows: a Visual Studio developer prompt (or `vcvars64.bat`) so `cl` and
  `nmake` are on `PATH`.

## 1. Build the engine

```sh
cmake -S yog -B yog/build -DCMAKE_BUILD_TYPE=Debug
cmake --build yog/build --parallel
```

On Windows with the developer prompt, the build output is
`yog\build\Debug\yogc.exe`; elsewhere it is `yog/build/yogc`.

## 2. First policy

Create `policy.yog`:

```text
version 2
input arg(text, any)

fact allowed_tool("read_file")

deny run_tool(Agent, Tool):
    arg("input.path", P)
    matches(P, "(^|/)\.env$")

allow run_tool(Agent, Tool):
    allowed_tool(Tool)
    obligation audit(Tool)
```

Ask the engine directly:

```sh
yog/build/yogc check policy.yog agent-1 run_tool read_file
# exit 0, ALLOW

yog/build/yogc check policy.yog agent-1 run_tool something_else
# exit 3, DENY (default deny)
```

The second command is the important one: the policy never mentions
`something_else`, and the answer is still `DENY`.

## 3. A typed JSON request

```sh
cat > request.json <<'JSON'
{"actor":"agent-1","action":"run_tool","resource":"read_file",
 "args":{"input":{"path":"/workspace/.env"}}}
JSON

yog/build/yogc check-json policy.yog request.json
# {"decision":"DENY",...}
```

Change the path to `/workspace/notes.txt` and run it again; the `allow` clause
matches and the `audit` obligation comes back as data. The engine never performs
it.

On PowerShell, create `request.json` with `Set-Content` and quote the JSON
carefully, or use the Python example below.

## 4. The enforcement point

The engine decides; the gateway performs obligations, holds approvals and writes
the audit chain. With the Python reference engine (nothing to build):

```sh
python examples/agents/python/guarded_tools.py
```

The example prints the decision for a safe call and a dangerous one. For the
same flow around a real function:

```python
from yog_platform.adapters import guard_function

@guard_function(policy="examples/claude_code/guard.yog")
def read_file(path: str) -> str:
    ...
```

An in-process guard can be bypassed by the agent's own code. For enforcement,
the agent must hold no credentials and reach tools only through a gateway or
sidecar (`docs/OPERATIONS.md`).

## 5. Run the tests you care about

```sh
# C tests: ctest, or run each executable on Windows
ctest --test-dir yog/build --output-on-failure

# platform + red team + soak against the real engine
YOGC="$PWD/yog/build/yogc" python -m pytest tests/platform tests/security/red_team tests/soak -q
```

Windows PowerShell:

```powershell
$env:YOGC = (Resolve-Path 'yog\build\Debug\yogc.exe').Path
python -m pytest tests\platform tests\security\red_team tests\soak -q
```

## 6. Where next

| If you want to… | Read |
| --- | --- |
| learn the language | [`TUTORIAL.md`](TUTORIAL.md), [`SPEC.md`](SPEC.md) |
| use it in an agent | [`COOKBOOK.md`](COOKBOOK.md), [`examples/`](../examples/) |
| deploy a sidecar | [`OPERATIONS.md`](OPERATIONS.md) |
| understand the guarantees | [`CLAIMS_VERIFICATION.md`](CLAIMS_VERIFICATION.md), [`SECURITY.md`](SECURITY.md) |
| see what is not supported | [`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md), [`ROBUSTNESS.md`](ROBUSTNESS.md) |

If a command fails, open an issue with the OS, commit and exact command. There
is no hosted service or package index yet; build from source.
