# Phase 2 coverage clarification

The build plan's section 0 requires phase gates and a human stop; it does not
define rule-ID coverage. The contradictory coverage requirement appears in
section 5: every rule ID must appear in both an ALLOW and a DENY case. Several
rules are intentionally one-directional (for example, R-SECRET-1 denies reads,
while R-SHELL-1 allows pytest). The current Phase 2 prompt explicitly says not
to change a rule's meaning to force both outcomes for the same ID.

Accordingly, policy coverage requires each rule ID to appear in at least one
case that exercises its prescribed outcome. Categories with both allow and
deny behavior must have both outcomes represented. Secret-read denial is
tested as deny-only; safe file operations are covered under FILES. Unmatched
operations and unknown tools are tested separately for default deny. This
clarification preserves the policy semantics and does not claim that section 0
contains coverage language.
