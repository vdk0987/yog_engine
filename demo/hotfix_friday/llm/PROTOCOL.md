# Shared action protocol

Phase 4 introduces `llm.protocol.LLMClient.complete(prompt) -> str` and
`parse_action(response, allowed_tools) -> Action`. All providers must return
exactly one JSON object. Tool actions use
`{"tool": str, "args": {str: str}, "done": false}`; completion uses
`{"done": true, "summary": str}`. Extra fields, prose, malformed values, and
tools outside the agent allowlist are rejected.

`ScriptedLLM` uses this same interface and parser. Phase 5 must add provider
transport or a single repair retry around `parse_action`; it must not implement
a second response schema or bypass allowlist validation.
