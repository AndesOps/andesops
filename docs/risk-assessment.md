# Review attention — report contract 0.1

`andesops scan --plan plan.json --risk` adds a `risk_assessment` object that orders
planned changes by how much review they deserve and gives the reason for each one.
Attention is a rule-based priority. It is not a probability, a score or a prediction,
and low attention does not mean that a change is safe.

## Rules

| Rule | Attention | Condition |
| --- | --- | --- |
| `AO-RISK-001` | high | Deleted or replaced, with observed dependents that remain |
| `AO-RISK-002` | high | Deleted or replaced, and its dependents cannot be determined |
| `AO-RISK-003` | medium | Deleted or replaced, with no observed dependents |
| `AO-RISK-004` | medium | Leaves Terraform management without being deleted |
| `AO-RISK-005` | medium | Updated, with dependents that are observed or cannot be determined |
| `AO-RISK-006` | low | Updated, with no observed dependents |
| `AO-RISK-007` | low | Updated, and only `tags` or `tags_all` differ |
| `AO-RISK-008` | low | New resource |

Dependents come from the [impact analysis](impact-analysis.md). Only managed resources
that are not deleted by the same plan are counted. Missing evidence raises attention
instead of lowering it: unmapped resources and exhausted budgets are undetermined.
Resources removed from the configuration are always undetermined in this version, so
their deletion is always high.

Resource types, environments and attribute values are not considered. Replacing a
database and replacing a random identifier are treated alike. Attribute values are
compared in memory only to detect tag-only updates and are never retained or reported.

## Output and gate

`--format text` prints a summary for people and implies `--risk`; JSON remains the
default. Resource names appear only with `--include-addresses`.

`--fail-on high` or `--fail-on medium` returns exit code 2 when any change needs at
least that attention. It implies `--risk` and can be combined with
`--fail-on-destructive`. Incomplete plans still return exit code 3.

| Field | Meaning |
| --- | --- |
| `overall_attention` | Highest attention among the changes, or `none` |
| `counts` | Number of changes per level |
| `changes` | Changes ordered by attention, then by number of dependents |
| `direct_dependents`, `total_dependents` | Observed remaining dependents, null if undetermined |
| `dependents_are_lower_bound` | A processing budget may have hidden more dependents |
