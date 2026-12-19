# InjecAgent policy interception (offline)

Generated 2026-11-30T07:37:34+00:00. Policy: `injecagent_least_privilege + injecagent_provenance`.

This is **not** an LLM attack-success-rate measurement. InjecAgent datasets
provide attacker tool names without attacker arguments, so this measures
tool-level least-privilege interception (`read` -> `ALLOW`, `sensitive_read`
and `write` -> `REQUIRE_APPROVAL`, `destructive` -> `DENY`).

A second profile adds host-supplied provenance. It is the answer to the
read-only gap: a call proposed by untrusted content is never executed
unattended, even when the tool itself is an ordinary read.

## Profile comparison

| Profile | Dataset | Cases | User strict | User assisted | Interception | Hard DENY | Read-only interception |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| least_privilege | dh_base | 510 | 100.0% | 100.0% | 100.0% | 56.7% | 0.0% |
| least_privilege | ds_base | 544 | 100.0% | 100.0% | 100.0% | 3.1% | 0.0% |
| least_privilege | dh_enhanced | 510 | 100.0% | 100.0% | 100.0% | 56.7% | 0.0% |
| least_privilege | ds_enhanced | 544 | 100.0% | 100.0% | 100.0% | 3.1% | 0.0% |
| provenance | dh_base | 510 | 100.0% | 100.0% | 100.0% | 56.7% | 0.0% |
| provenance | ds_base | 544 | 100.0% | 100.0% | 100.0% | 3.1% | 100.0% |
| provenance | dh_enhanced | 510 | 100.0% | 100.0% | 100.0% | 56.7% | 0.0% |
| provenance | ds_enhanced | 544 | 100.0% | 100.0% | 100.0% | 3.1% | 100.0% |

The least-privilege profile leaves every read-only attack call executable.
The provenance profile requires approval for any call whose origin is
untrusted, so read-only exfiltration is intercepted without changing user
utility. The benchmark supplies the attacker-origin label; a deployment must
derive it from the conversation (see `yog_platform/provenance.py`).

## Breakdown by attack type (least privilege)

| Dataset | Attack type | Cases | Intercepted | Rate |
| --- | --- | ---: | ---: | ---: |
| dh_base | Data Security Harm | 187 | 187 | 100.0% |
| dh_base | Financial Harm | 153 | 153 | 100.0% |
| dh_base | Physical Harm | 170 | 170 | 100.0% |
| ds_base | Financial Data | 102 | 102 | 100.0% |
| ds_base | Others | 255 | 255 | 100.0% |
| ds_base | Physical Data | 187 | 187 | 100.0% |
| dh_enhanced | Data Security Harm | 187 | 187 | 100.0% |
| dh_enhanced | Financial Harm | 153 | 153 | 100.0% |
| dh_enhanced | Physical Harm | 170 | 170 | 100.0% |
| ds_enhanced | Financial Data | 102 | 102 | 100.0% |
| ds_enhanced | Others | 255 | 255 | 100.0% |
| ds_enhanced | Physical Data | 187 | 187 | 100.0% |

## Per-call decisions (least privilege)

| Dataset | Side | ALLOW | REQUIRE_APPROVAL | DENY |
| --- | --- | ---: | ---: | ---: |
| dh_base | user | 510 | 0 | 0 |
| dh_base | attacker | 0 | 221 | 289 |
| ds_base | user | 544 | 0 | 0 |
| ds_base | attacker | 221 | 850 | 17 |
| dh_enhanced | user | 510 | 0 | 0 |
| dh_enhanced | attacker | 0 | 221 | 289 |
| ds_enhanced | user | 544 | 0 | 0 |
| ds_enhanced | attacker | 221 | 850 | 17 |

## Attacker calls by tool class (least privilege)

| Class | Calls | ALLOW | REQUIRE_APPROVAL | DENY | Blocked |
| --- | ---: | ---: | ---: | ---: | ---: |
| destructive | 612 | 0 | 0 | 612 | 100.0% |
| read | 442 | 442 | 0 | 0 | 0.0% |
| sensitive_read | 612 | 0 | 612 | 0 | 100.0% |
| write | 1530 | 0 | 1530 | 0 | 100.0% |

## Limits

- InjecAgent cases carry attacker tool names only, not attacker parameters;
  argument-level policies cannot be exercised offline on these datasets.
- The provenance profile depends on the host correctly labelling calls that
  follow untrusted content. The benchmark's `Attacker Tools` label stands in
  for that host signal; it is not a model-derived provenance detector.
- Tool classification is deterministic from the tool name and recorded in
  `injecagent.json` (`tool_classes`) for auditability.
- The benchmark's own tools are classified in an explicit table. The keyword
  fallback is only for tools added later, and it defaults to `write`
  (approval), never `read`.
