# ADR 0002 — Rule-based attention and team policy

Status: proposed for review.

## Context
A dependency graph alone does not tell a reviewer where to look. A numeric score would
suggest a precision that plan evidence cannot support.

## Decision
Order changes in three levels with published rules, and report every rule that matched with
its reason. Missing evidence raises attention. Provider rules use resource types only, from
short curated lists checked against the provider schema; attribute values are never read for
them. Recommendations are fixed text for each rule. Teams adapt the gate with a TOML file,
read with the standard library, whose exceptions require a reason and an expiry date.

## Consequences
Results are deterministic and explainable, and need no network or credentials. AndesOps
cannot judge the content of a rule, such as an open port, nor the importance of an
environment. The type lists need maintenance, and a type that is missing falls back to the
general rules without a warning.

## Non-goals
No scores or probabilities, no policy language with expressions, no automatic approval and
no remediation.
