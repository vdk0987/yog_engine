# Audit Log Retention and Redaction Policy

This document states how the hash-chained audit log (`yog_platform/audit.py`)
is meant to be run: what it stores, what it deliberately does not store, how
long to keep it, how to rotate it, and what it cannot protect against. It is a
policy for operators, not a claim that the log is a complete compliance
solution.

## 1. What the log records

Every record is one JSON object per line with these chain fields:

| Field | Meaning |
| --- | --- |
| `seq` | 1-based position in the chain |
| `ts` | wall-clock seconds from the process clock |
| `prev_hash` | SHA-256 of the previous record (`"0" * 64` for the first) |
| `hash` | SHA-256 over the previous hash and this record's canonical JSON |

The gateway adds:

| `kind` | Fields |
| --- | --- |
| `obligation:audit` | `agent`, `tool`, `request_hash`, obligation `args` |
| `gateway` | `request_hash`, `status`, `decision`, `approver` |
| `gateway` (shadow) | `shadow: true`, `request_hash`, `would_have_status`, `would_have_decision` |

`request_hash` is a digest of the request parts that identify the call. Request
argument **values** are not written. Obligation `args` are policy-authored
values (for example the tool name), not raw request data.

## 2. What is deliberately absent

- Raw tool arguments, prompts, file contents and HTTP bodies.
- Secrets, tokens and credentials.
- The policy source text.

If an investigation needs request content, it must come from the tool's own
logs under its own retention policy. Do not "fix" this by teaching the audit log
to store arguments: it would turn the security record into a data store of
everything an agent touched.

Decision logs are separate (`docs/OPERATIONS.md`): values are redacted by
default; `--decision-log-raw` is an explicit opt-in for debugging and must not
be left on in production.

## 3. Recommended retention

These are defaults, not legal advice. Follow the stricter of this table and the
rules that apply to your organisation.

| Data | Online retention | Archive | Notes |
| --- | --- | --- | --- |
| Audit chain (`audit.log`) | 90 days | 1 year | security investigations, access reviews |
| External checkpoints (count + last hash) | 1 year | 7 years | needed to detect tail truncation |
| Decision logs | 7–30 days | none by default | contain request metadata; redact values |
| Shadow-mode records | 30 days | none | rollout evidence, then discard |

Regulated environments may require longer. If you shorten retention below the
incident-response window, record the decision and the approver.

## 4. Integrity and checkpoints

`audit.verify(path)` walks the whole chain and fails on a modified, deleted,
reordered, malformed or re-appended record. It refuses to extend a log that is
already damaged.

A hash chain **cannot detect tail truncation on its own**: removing the last
*N* records leaves a valid shorter chain. The operator must record the current
`count` and `last_hash` somewhere else (a metrics system, a ticket, a separate
append-only store) and pass them to `verify(..., expected_count=..., expected_last_hash=...)`.

Recommended cadence: at least once per day, and before and after any rotation.
The sidecar exposes the current count through `/metrics`; scrape it into a
system the application cannot rewrite.

## 5. Rotation

The log has no built-in rotation, on purpose: silently rolling a file would
break the "one continuous chain" property.

1. Stop the writers (or switch traffic to another instance).
2. Run `audit.verify` and record the final `count` and `last_hash` externally.
3. Move the file to cold storage with its checksum and the checkpoint record.
4. Start a new log; the first record starts from the genesis hash and `seq = 1`.
5. Keep the checkpoint mapping (old file → count, last hash) for the archive
   retention period.

Never truncate a live log in place, and never "repair" a chain by recomputing
hashes. A broken chain is evidence, not a formatting problem.

## 6. Access and protection

- The log is append-only from the application's point of view. Run the service
  as a user that can append but not rewrite history where the filesystem allows
  it (for example an append-only mount or a write-once bucket).
- Restrict read access: the log reveals agent names, tools, decisions and
  timing.
- The chain provides integrity, **not confidentiality**. Encrypt the volume or
  bucket if the contents are sensitive.
- Ship records to a second system with independent credentials; a host
  compromise otherwise takes the log with it.

## 7. Legal hold and incidents

- On a suspected incident, stop rotation and preserve the current file, the
  external checkpoints and the matching decision logs.
- Record who exported what, when, and the verified count/hash at export time.
- Do not delete the log to "clean up" after a false positive; annotate instead.
- A failed audit write already blocks an allowed call (`docs/OPERATIONS.md`).
  Treat a sudden run of `the audit log is not writable` as an availability
  incident, not a logging nuisance.

## 8. Limits

- Wall-clock `ts` can jump; order is defined by `seq` and the hash chain, not by
  timestamps.
- A compromised host with the signing process can forge a new chain from
  genesis. Only an external checkpoint plus independent storage detects that.
- The chain proves internal consistency and tamper evidence; it does not prove
  that an event happened if the application never wrote it.
- Retention here is a recommendation. Legal and regulatory review remains an
  external gate (see `docs/ONE_ZERO_FREEZE_CHECKLIST.md`).
