# ADR 0001 — Offline, deterministic core

Status: proposed for review.

## Context
Infrastructure plans contain sensitive data and only partial knowledge of
runtime dependencies. A useful risk engine must avoid implying certainty.

## Decision
Start with a single Python repository, local JSON plan input and a versioned
report. Use standard-library dataclasses, argparse and unittest to minimize
runtime dependencies. Separate parsing and analysis from presentation.
Do not retain raw resource values in normalized models. Fail closed when
completeness is unconfirmed, operations are unsupported or planning failed.

## Consequences
No cloud credentials or runtime network are required. Only plan-level
classification is supported in this increment. Future dependency analysis
will record evidence and unresolved references; it will not equate references
with confirmed operational outages. Provider-specific rules and OpenTofu
compatibility require real, sanitized regression fixtures.

## Non-goals
No Terraform apply, no cloud scanning, no ML, no dashboard, no external
plugins, and no automatic remediation in the first increment.
