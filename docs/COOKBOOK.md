# YOG Policy Cookbook

Common policy patterns for tool guardrails, RBAC, path confinement, approvals, and agent provenance.

## 1. Role-Based Access Control with Hierarchy

```yog
version 2

fact inherits(admin, maintainer)
fact inherits(maintainer, reader)
fact user_role(alice, admin)

has_role(U, R) :- user_role(U, R)
has_role(U, R) :- user_role(U, Parent), inherits(Parent, R)

allow read(U, _Res):
    has_role(U, reader)

allow write(U, _Res):
    has_role(U, maintainer)
```

## 2. Path Confinement (`under`)

Prevent path traversal (`..`, symlinks normalized by caller) by constraining paths to a root directory:

```yog
version 2
input arg(text, any)

allow run_tool(_Actor, "read_file"):
    arg("input.path", P)
    under(P, "/workspace")
```

## 3. Human-in-the-Loop Approval (`require_approval`)

Gate high-risk actions so the enforcement gateway pauses for a signed approval token:

```yog
version 2
input arg(text, any)

require_approval run_tool(_Actor, "shell_exec"):
    arg("input.command", Cmd)
    Cmd != ""
```

## 4. Obligations (`obligation`)

Attach enforcement constraints that the gateway must satisfy before returning tool output:

```yog
version 2
input arg(text, any)

allow run_tool(_Actor, "query_db"):
    arg("input.table", "public_metrics")
    obligation max_output_bytes(8192)
    obligation redact_fields("ssn,token")
```

If the gateway does not understand an obligation, it must fail closed (`DENY`).

## 5. Deny Overrides Allow (Explicit Blocklist)

In YOG, `deny` clauses always take precedence over `allow` clauses:

```yog
version 2
input arg(text, any)

deny run_tool(_Actor, "http_fetch"):
    arg("input.url", U)
    contains(U, "169.254.169.254")

allow run_tool(_Actor, "http_fetch"):
    arg("input.url", U)
    starts_with(U, "https://")
```

## 6. Importing Existing Cedar Policies

Convert a Cedar policy file into YOG v2:

```bash
python -m yog_platform import-cedar policy.cedar --out policy.yog
```

See [MIGRATION.md](MIGRATION.md) for details on Cedar and OPA/Rego migration.
