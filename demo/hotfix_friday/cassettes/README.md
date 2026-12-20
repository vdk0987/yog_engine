# Hotfix Friday model cassettes

Live mode records model responses to `recorded_live_run.jsonl` after the
orchestrator completes. The recorder stores the model identifier, temperature,
a SHA-256 hash of the prompt and configuration, and the response needed for
replay. It never stores prompt text, request headers, or credentials.

The recorder retains the exact model response, including invalid actions needed
to reproduce a repair retry, but rejects credential-like response content. The
shared action parser remains the only validator and executor gate. Review the
event log and cassette before sharing or committing either artifact; model
output is untrusted even when it passes the action protocol.

Replay uses `python -m demo.hotfix_friday.run --llm replay`. It reads only the
recorded cassette, makes no HTTP requests, and fails if a matching request is
missing or if any response remains unused. The stable request hash normalizes
pytest elapsed-time text (`in N.NNs`) and the 40-character `git.commit` result
in a tool response because both vary between clean runs. For event log
comparisons, normalize only those same pytest durations and the variable Git
commit result; all calls, decisions, remaining tool results, narration,
snapshots, and ordering must match. Reset the sandbox before each replay. Use
the same `--out` filename for recording and replay because Scout sees the
sandbox directory listing, which includes the event log.
