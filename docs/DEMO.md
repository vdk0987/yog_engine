# Demo Script (3 minutes)

**Status: script only; the video has not been recorded (issue #45).** This is a
shot-by-shot plan so the recording is a fill-in, not a new design. It uses only
the deterministic engine and the offline red-team suite; no model, API key or
network is needed.

## Before recording

- Clean checkout on `main` at the tag or commit being demonstrated.
- Build in advance so the video does not wait on CMake:
  `cmake -S yog -B yog/build -DCMAKE_BUILD_TYPE=Debug && cmake --build yog/build --parallel`.
- Terminal font large enough for 1080p; hide shell prompts with secrets; no
  `.env` on screen.
- Windows: use PowerShell with `$env:YOGC` set, or record on Linux for the
  simpler paths. Do not mix the two in one take.

## 0:00–0:15 — What it is

On screen: the README banner.

Say: "YOG is a small deterministic policy engine for AI agent tool calls. The
agent asks before it acts; YOG answers ALLOW, DENY or REQUIRE_APPROVAL, with a
reason and obligations. YOG never executes anything."

## 0:15–0:45 — One policy, two answers

Show `policy.yog` from `docs/QUICKSTART.md` (allow `read_file`, deny `.env`).

```sh
yogc check policy.yog agent-1 run_tool read_file        # ALLOW, exit 0
yogc check policy.yog agent-1 run_tool drop_database    # DENY,  exit 3
```

Say: "The second action is not mentioned in the policy. Unknown actions are
denied by default; DENY beats approval, approval beats allow."

## 0:45–1:15 — A typed request cannot inject policy

```sh
yogc check-json policy.yog request-allow.json   # ALLOW + audit obligation
yogc check-json policy.yog request-dotenv.json  # DENY
```

Show `request-dotenv.json` containing
`"path": "/workspace/.env"` and a string that looks like a fact.

Say: "The JSON parser flattens the request into typed facts. A value is data; it
never becomes policy text, so an agent cannot grant itself a role by choosing
its arguments."

## 1:15–1:50 — The enforcement point

Run the gateway example:

```sh
python examples/agents/python/guarded_tools.py
```

Show the audit log line and the obligation.

Say: "The engine returned `audit` as data. The gateway performed it, wrote a
hash-chained record, and would have refused the call if it could not write. The
log stores a hash of the request, not the arguments."

Optional: `--shadow` on the sidecar, one line: "you can log what a policy would
block before enforcing it."

## 1:50–2:30 — Adversarial tests

```sh
YOGC="$PWD/yog/build/yogc" python -m pytest tests/security/red_team -q
```

Show `95 passed`.

Say: "Ninety-five adversarial tests against the real engine: forged context,
argument smuggling, approval replay, audit tampering, poisoned output, bundle
tampering and sidecar faults. These are deterministic tests, not a live-model
attack-success rate — that run is still external."

## 2:30–3:00 — What is not shown

On screen: `docs/PLATFORM_SUPPORT.md` or the README "Known gaps".

Say: "No external security review yet, no beta users, nothing published to an
index, and no formal proof. The claims document lists exactly what is verified
and what is not. That is the honest state of the project."

End on the repository URL.

## Recording checklist

- [ ] A take shows a real `ALLOW` and a real `DENY` with exit codes.
- [ ] The injection example is shown, not just described.
- [ ] The audit record is visible and contains no raw argument values.
- [ ] The red-team count matches the commit being recorded.
- [ ] The "not shown" segment is included; do not cut it for time.
- [ ] No token, `.env`, key or customer data appears in any frame.

When recorded, put the URL here and in `README.md`, and close issue #45.
