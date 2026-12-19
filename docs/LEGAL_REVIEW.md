# Legal Review Scope and Status

**Status: not performed.** No lawyer or compliance reviewer has reviewed this
repository. This document records the questions a review must answer and the
current self-assessment, so the external step is a fill-in rather than a design
exercise. Nothing here is legal advice.

Tracking issue: #47.

## 1. Licensing

| Item | Current state | Question for counsel |
| --- | --- | --- |
| Project licence | Apache-2.0 (`LICENSE`) | Is Apache-2.0 the intended outbound licence for the engine, platform and bindings? |
| Legacy code | MIT notice preserved in `NOTICE` for code released before the change | Is the `NOTICE` wording sufficient, and does the MIT grant cover all pre-change contributions? |
| Contributions | `CONTRIBUTING.md`; no CLA recorded | Do contributions need a DCO, CLA or explicit licence grant? |
| Generated artefacts | wheels, crates, npm package, archives | Do bundled headers/sources carry the right notices? Is `NOTICE` included in every artefact? |
| Name and marks | "YOG" used as a project name | Any trademark conflict or need for a trademark policy? |

The release archive currently contains `LICENSE` and the header; it does **not**
contain `NOTICE`. Counsel should confirm whether the MIT portion requires
`NOTICE` in binary distributions, and the release workflow should be changed if
so.

## 2. Dependency licences

The project deliberately has few runtime dependencies, but the inventory is not
complete.

| Ecosystem | Runtime dependencies | Notes |
| --- | --- | --- |
| C engine | none (C11 + libc) | no third-party source in `yog/src` |
| Python platform (`yog_platform`) | none | standard library only |
| Python wheel | none at runtime | `ctypes` over the bundled shared library |
| Rust crate | none in `[dependencies]` | `build.rs` builds the C library |
| WASM npm package | none declared | Emscripten output bundled |
| VS Code extension | none declared | grammar only |
| Integration tests | pytest, LangChain, OpenAI Agents, Claude Agent SDK, MCP, requests, PyYAML | test-only; not shipped |
| Go benchmark adapters | OPA Go SDK and Cedar tooling | benchmark-only; not shipped |
| Container | `debian:bookworm-slim`, `python:3.11-slim` | confirm base-image licences and redistribution terms |

Action: generate a full dependency-licence inventory (the CycloneDX SBOM in CI
is a start) and have counsel confirm compatibility with Apache-2.0.

## 3. Cryptography and export control

- `yog_platform/ed25519.py` implements Ed25519 policy-bundle signatures in pure
  Python.
- Release signing uses Sigstore Cosign keyless OIDC; the repository does not
  ship a signing key.
- TLS is not implemented in the sidecar; deployments terminate TLS in front of
  it.

Questions: does the Ed25519 implementation or the release-signing flow trigger
export-control or cryptography-notification obligations in the target
jurisdictions? Is the "no TLS in the sidecar" statement clear enough for
deployers?

## 4. Privacy and audit data

`docs/AUDIT_LOG_POLICY.md` recommends retention periods and states that raw tool
arguments are not stored. Questions:

- Are the recommended retention periods lawful for the target jurisdictions
  (GDPR-style minimisation, sector rules, litigation holds)?
- Is `request_hash` plus agent/tool names personal data in the intended
  deployments?
- Do the redaction defaults for decision logs meet the deployer's obligations?
- What must a data-processing agreement say when YOG runs as a sidecar?

## 5. Claims and disclaimers

The README says "experimental, not production-ready", no external review, no
formal proof, and the package indexes are unpublished. Questions:

- Are the warranty and liability disclaimers in Apache-2.0 sufficient for a
  security product?
- Does any documentation wording create an express or implied warranty (for
  example "fail closed", "deterministic", "injection-proof")? These are tested
  claims with stated limits, not guarantees; counsel should confirm the wording.
- The benchmark and agent-security documents state what is **not** claimed. Is
  that framing sufficient?

## 6. Sign-off template

When the review happens, record:

```text
Reviewer:
Organisation:
Date:
Documents reviewed (commit SHA):
Licence conclusion:
Dependency conclusion:
Export-control conclusion:
Privacy/retention conclusion:
Warranty/disclaimer conclusion:
Open items:
Signature / approval reference:
```

Update this file with the outcome and remove "not performed". Until then, no
document may claim that a legal review has taken place.

## 7. What the repository already does

- Keeps the Apache-2.0 licence and the legacy MIT notice in `NOTICE`.
- Has no runtime Python, Rust or npm dependencies.
- Generates a CycloneDX SBOM in CI and attaches it to a release.
- Documents audit-log retention as a recommendation, not a legal conclusion.
- States the experimental status and the external gates in the README and
  `docs/ONE_ZERO_FREEZE_CHECKLIST.md`.
