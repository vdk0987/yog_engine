# Token Harbor provider contract

Provider facts verified from official Token Harbor documentation on 2026-12-20.
No live API request was made during discovery or implementation.

## Verified API

- Credential profiles are environment variables named
  `TOKEN_HARBOR_KEY_ACCOUNT_A`, `TOKEN_HARBOR_KEY_ACCOUNT_B`, and so on. The
  CLI requires an explicit matching `--account` alias for live runs. The
  implementation loads only that alias and has no dotenv or secret-file
  loader.
- Base URL: `https://tokenharbor.ai/v1`.
- Chat endpoint: `POST /v1/chat/completions`.
- Authentication: `Authorization: Bearer thk_live_…`.
- The endpoint is OpenAI Chat Completions-compatible. A non-streaming response
  contains text at `choices[0].message.content`.
- Request fields used here are `model`, one user `messages` entry, and
  `temperature: 0`. Temperature values from 0 to 2 are accepted; some models
  may ignore sampling settings.
- The current free model catalog includes `deepseek-v4.1-flash:free` and
  `mimo-v2.6-flash:free`. The live client defaults to
  `deepseek-v4.1-flash:free`; availability can change.
- DeepSeek V4.1 Flash (Free) has a 1,048,576-token context window and a
  128,000-token maximum output. A default output limit was not verified.
- Free accounts have documented request limits of 60/minute and 1,800/hour per
  account, plus 100/minute and 3,000/hour per IP. A 429 includes
  `Retry-After`, expressed in seconds; wait that many seconds. The client
  retries the same selected account a bounded number of times and never
  substitutes credentials. If the required wait exceeds the client's
  60-second bound, it stops without retrying early.
- Free-model allowance is value-based over a rolling seven-day window. The
  documented `GET /api/cli/free-tier` endpoint reports `exhausted`,
  `free_unavailable`, `models_enabled`, and current free model IDs. It is
  read-only, does not count against request rate or allowance, and may be
  cached for 15 seconds. The live client checks it before each free-model
  completion at the canonical Token Harbor base URL and stops if the selected
  account cannot use that model. A custom base URL does not receive this
  Token-Harbor-specific preflight.
- Free-route prompts and responses may be retained by Token Harbor, read by
  its staff, and processed by model providers under their terms. Live mode
  requires `--approve-network`; only synthetic sandbox content is intended to
  be sent.
- The Terms describe accounts as non-transferable, keys as bearer tokens, and
  prohibit attempts to bypass rate limits. The client therefore selects one
  alias per run, retries only that credential, and has no batch distributor or
  automatic account switch.

Example, using an environment variable rather than a key argument:

```sh
TOKEN_HARBOR_KEY_ACCOUNT_A=... \
  python -m demo.hotfix_friday.run --llm live --account account_a --approve-network
```

Each device/run must use its account owner's own key. The CLI has no batch
coordinator, shared quota pool, automatic account selection, or credential
fallback. `.env.demo` is ignored by Git but is not read by the application.

## Not verified

- JSON mode or structured-output support.
- Native tool/function calling for this model.
- Provider-recommended connection or request timeouts.
- Whether the chat-completion endpoint returns usage counters on every
  response. The client records OpenAI-compatible token counters only when
  present and never calculates missing values.
- A documented chat-completion status/body specifically identifying an
  exhausted free allowance. The integration therefore checks the documented
  allowance endpoint before sending a `:free` completion.
- Whether a shared application may hold or pool credentials from separately
  owned accounts. The implementation does not pool allowances, distribute
  work across accounts, or switch credentials. Each device/run must explicitly
  select its own account alias, and a failure never triggers another account.

The configured timeout values (connect 5s, read 60s, write 10s, pool 5s) are
client safeguards, not Token Harbor recommendations.

## Sources

- [Chat APIs](https://tokenharbor.ai/docs/api/curl)
- [Quickstart](https://tokenharbor.ai/docs/getting-started/quickstart)
- [Free model catalog](https://tokenharbor.ai/models?category=free)
- [DeepSeek V4.1 Flash (Free)](https://tokenharbor.ai/models/deepseek-v4.1-flash:free)
- [Rate limits](https://tokenharbor.ai/docs/api/rate-limits)
- [Allowance endpoint](https://tokenharbor.ai/docs/api/allowance)
- [Terms of Service](https://tokenharbor.ai/terms)
