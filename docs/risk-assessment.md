# Review attention — report contract 0.2

`andesops scan --plan plan.json --risk` adds a `risk_assessment` object that orders
planned changes by how much review they deserve and gives the reason for each one.
Attention is a rule-based priority. It is not a probability, a score or a prediction,
and low attention does not mean that a change is safe.

## General rules

These apply to any provider.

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
The dependents of removed resources come from the prior state in the plan; if it does not
record the resource, they are undetermined.

Environments and attribute values are not considered: AndesOps knows that a security rule
changes, not whether the new rule is correct. Attribute values are compared in memory only
to detect tag-only updates and are never retained or reported.

## Azure rules

| Rule | Attention | Condition |
| --- | --- | --- |
| `AO-AZURE-001` | high | A type that can hold persistent data is deleted or replaced |
| `AO-AZURE-002` | high | A network, routing or DNS rule is deleted while its target remains |
| `AO-AZURE-003` | medium | Such a rule is added to something that may be in use, or updated |
| `AO-AZURE-004` | medium | An access grant is deleted or replaced |
| `AO-AZURE-005` | medium | Access is updated, or granted on something that may be in use |
| `AO-AZURE-006` | high | A management lock is deleted or replaced |

The [curated type lists](../src/andesops/azure.py) are intentionally small, and every type
was checked against the azurerm 5.16.0 schema. Other types use the general rules only. The
target of a rule is what it depends on, except resource groups. If no target is observed,
AndesOps assumes that it exists and is in use. When a rule is added or deleted together
with its target, the Azure rule does not apply.

A change can match several rules. The highest attention wins and all reasons are reported.

## Output and gate

`--format text` prints a summary for people and implies `--risk`; JSON remains the
default. Resource names appear only with `--include-addresses`.

`--fail-on high` or `--fail-on medium` returns exit code 2 when any change needs at
least that attention. It implies `--risk` and can be combined with
`--fail-on-destructive` and with a [policy file](policy.md). Incomplete plans still return exit code 3.

| Field | Meaning |
| --- | --- |
| `overall_attention` | Highest attention among the changes, or `none` |
| `counts` | Number of changes per level |
| `changes` | Changes ordered by attention, then by number of dependents |
| `rule_id`, `reason` | The rule that decides the attention |
| `signals` | Every matching rule, with its reason and a recommendation or null |
| `action_reason` | Why Terraform deletes or replaces the resource, or null |
| `replacement_attributes` | Names, never values, of the root attributes that force replacement |
| `direct_dependents`, `total_dependents` | Observed remaining dependents, null if undetermined |
| `dependents_are_lower_bound` | A processing budget may have hidden more dependents |
