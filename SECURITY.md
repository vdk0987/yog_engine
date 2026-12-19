# Security Policy

YOG is an authorization engine: a bug can turn a `DENY` into an `ALLOW`. We
take reports seriously and prefer private disclosure.

## Supported versions

| Version | Supported |
| --- | --- |
| `1.x` | security fixes in the latest minor/patch |
| `0.x` (alpha) | not supported; upgrade to `1.x` |

Nothing is published to PyPI, crates.io or npm yet, so there is no supported
binary distribution to patch. Build from the tagged source.

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a suspected
vulnerability.**

Use GitHub's private vulnerability reporting:

<https://github.com/yog-AGuardrailSystem/yog_engine/security/advisories/new>

If that form is unavailable, contact a repository admin privately and say only
that you have a security report; do not include exploit details in a public
channel.

Please include:

- the affected component (`yog` C engine, `yog_platform`, a binding, CI);
- the version or commit;
- a minimal policy and request that demonstrates the issue;
- the observed and expected decision;
- impact (for example: fail-open, cross-request state, policy injection, crash);
- whether you intend to publish, and any deadline.

## What to expect

- Acknowledgement within **7 days** (best effort; this is a small project).
- An assessment and a remediation plan, or a clear "not a vulnerability"
  explanation with reasoning.
- Credit in the advisory unless you ask to stay anonymous.
- Coordinated disclosure: we aim for a fix and advisory within **90 days**.
  We will agree a date with you rather than publish over your objection.

There is no bug bounty.

## Scope

In scope:

- the C engine and public ABI (`yog/`, `yog/include/api/yog.h`);
- the Python platform (`yog_platform/`) and its gateway, sidecar, bundles,
  approvals, audit log and extractors;
- the Python, Rust and WASM bindings;
- the release and CI workflows in this repository.

Out of scope (report upstream or to the deployer):

- a policy that grants more than its author intended — policies are code;
- misconfiguration of a deployment (TLS, keys, container hardening);
- vulnerabilities in third-party dependencies with no YOG-specific impact;
- denial of service that requires the ability to replace the policy or the
  embedding process (the threat model already trusts those);
- findings that require the attacker to already control the host.

See [`docs/SECURITY.md`](docs/SECURITY.md) for the threat model and
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the assets and trust
boundaries.

## Safe harbour

We will not pursue legal action for good-faith research that:

- stays within the scope above;
- avoids privacy violations, data destruction and service disruption;
- gives us reasonable time to fix the issue before publication;
- does not exploit a finding beyond the minimum needed to demonstrate it.

## Hardening already in the repository

- `docs/SECURITY.md` — trust boundaries and mitigations.
- `docs/ROBUSTNESS.md` — fuzzing, red-team and soak evidence.
- `docs/AUDIT_LOG_POLICY.md` — retention, redaction and checkpoints.
- `docs/EXTERNAL_REVIEW_PACKAGE.md` — the package for an independent review.
- `.github/workflows/security.yml` — secret scan, dependency audits and SBOM.

An independent security review has **not** been completed; issue #38 tracks it.
