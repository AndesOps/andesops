# Dependency evidence — report contract 0.3

## Purpose

Extract direct, traceable configuration relationships from a Terraform JSON plan.
This increment is intentionally conservative; it is not Terraform's internal
execution graph or a cloud topology. It does not analyze runtime traffic, compute
transitive impact or predict failures.

The representation is based on the
[Terraform JSON format](https://developer.hashicorp.com/terraform/internals/json-format).
Terraform exports references from unevaluated expressions, including redundant
traversal steps after each reference. AndesOps takes the most specific step that
exactly equals a known address, input variable or module output, and never guesses
from a name prefix.

## Input and scope

- Opt in with `andesops scan --plan plan.json --dependencies`.
- A node corresponds to one unique change entry matched to one configuration
  declaration with the same module path, name, mode and type. Instances of `count`
  and `for_each` resources or modules are separate nodes.
- A deleted or forgotten resource that is no longer declared is also a node when the
  prior state in the plan records it.
- A moved resource is mapped at its new address. The state of its dependents can still record
  the old one, which is followed too. If another resource now uses the old address, both are
  linked; this can over-report.
- Deposed objects, unsupported modes/operations, ambiguous addresses and
  other resources without a matching declaration are not mapped.
- A data source that Terraform already read has no change entry. References to it are
  followed to the resources behind it.
- Configuration expressions, `count`/`for_each` expressions and explicit `depends_on`
  entries are considered, including those of module calls and outputs. Module inputs
  and outputs are followed across nested modules to the resources behind them.
- A reference to a whole resource, or with a key Terraform does not export (such as
  `count.index`), links to all known instances. This can over-report.
- Terraform omits expansion expressions such as `toset(["a"])`, so instance keys are
  taken from the planned changes and not checked against the configuration.
- Terraform exports references to `local.x` but not its definition. For resources that
  already exist, the prior state covers them, as described below. New resources that use
  locals are counted in `unresolved_dependent_count`. References inside `dynamic` blocks, and
  lifecycle rules such as `replace_triggered_by`, are absent from the JSON plan and cannot be
  detected or counted. [The graph of Terraform](#the-graph-of-terraform) has all of them.
- Resource attribute values, provisioners, provider configuration and live discovery
  are not evaluated.
- Missing configuration is not an empty dependency graph; it is unavailable.
- An expression's literal constant values are never traversed for evidence.

## The graph of Terraform

Terraform knows more than its JSON plan says. Save its graph in the same folder, and add it:

```bash
terraform graph > graph.dot
andesops scan --plan plan.json --graph graph.dot --format text --include-addresses
```

The commands are the same in Linux, macOS and Windows, and with `tofu graph`. It needs no account, and
it finds the dependencies that go through locals, `dynamic` blocks, `replace_triggered_by` and
provider settings, also for new resources.

- It is more evidence for the same engine. What the configuration already explains keeps its more
  precise answer, because the graph has no instances: `azurerm_subnet.main["a"]` and `azurerm_subnet.main["b"]` are one.
- A pair that only the graph has links all the instances, which can over-report.
- Save it from the same configuration as the plan, without `-plan`. If a managed resource of the
  plan is not in the graph, AndesOps ends with code 3. It cannot notice other differences.
- A resource that the configuration no longer has is not in the graph. The prior state covers it.
- The graph has the names of your resources, and no values.

## Prior state

The plan contains the state before the change. For each object Terraform records all of
its ancestors, and while planning it
[merges](https://github.com/hashicorp/terraform/blob/v1.10.5/internal/terraform/node_resource_plan_instance.go)
the dependencies of the last apply with those of the current configuration. That record
can therefore be older than the configuration, and does not say which ancestors are direct.

AndesOps uses it only where the configuration cannot answer: for resources that were
removed, and for resources with a reference it could not follow. A recorded ancestor that
is already reachable through other edges is not added again. A resource
that stopped using a removed one still appears as its dependent, because the change affects
both; this can over-report. Only addresses and `depends_on` are read, never the attribute values stored in the state.

## Output

The existing scan report remains schema version 0.1. The optional
`dependency_graph` object has its own schema version 0.3.

| Field | Meaning |
| --- | --- |
| `status` | `partial` for available root configuration; `not_available` otherwise |
| `scope` | `configuration_and_prior_state_evidence` |
| `plan_incomplete` | Parent scan cannot confirm completeness within its own scope |
| `nodes` | Mapped resource indices and operations, addresses only by opt-in |
| `edges` | Sorted unique dependent-to-dependency pairs, with sorted evidence kinds |
| `unmapped_resource_count` | Plan change entries not represented as graph nodes |
| `unresolved_reference_groups` | Nonempty examined groups with no resolved non-self target |
| `unmatched_reference_entries` | Examined entries without an exact non-self eligible target |
| `unresolved_local_references` | Examined references to local values, a known blind spot |
| `unresolved_dependent_count` | Resources with an unresolved reference and no recorded state |
| `invalid_reference_groups` | Malformed reference groups encountered |
| `budget_exhausted` | Reference or edge processing limit was reached |
| `terraform_graph_used` | Whether `--graph` added its evidence |
| `limitations` | Non-runtime scope and coverage caveats |

Each edge has `dependent_index`, `dependency_index`, and an `evidence` array.
Possible evidence kinds are `configuration_reference` (same module),
`module_reference` (reached through a module input, output or expansion),
`data_source_reference` (reached through a data source already read),
`explicit_depends_on`, `prior_state` and `terraform_graph` (only with `--graph`). A pair may have several.
The indices match existing resource indices in the scan;
they are stable within one plan, not identifiers across different plans.

Example: a subnet references a virtual network. If their resource indices are
3 and 2, the edge is `dependent_index: 3, dependency_index: 2`.
There is no inferred relationship simply because resource names share a prefix.

Reference counts include redundant attribute traversals and unsupported
reference types. They are diagnostic counters, not unique unresolved dependency
counts. A missing edge is not proof that two resources are independent.
Cycle detection and transitive reachability are available separately with the
[optional impact analysis](impact-analysis.md); the direct graph does not change.

## Safety and bounds

The default output excludes addresses, expression text and all resource values.
The optional address flag may expose identifiers, just as with the original scan.
Process at most 100,000 reference entries and retain at most 20,000 unique edges;
also bound target resolution to 1,000,000 steps. On reaching a limit, return partial
evidence with `budget_exhausted: true`.
The existing 32 MiB input size limit remains in place.

This graph is advisory. It does not add new blocking policies or change exit codes.
The existing destructive-change gate retains its fail-closed behavior for invalid
or incomplete plans. A passed gate is not a safety certification.

## Validation status

`dependencies.plan.json` is hand-authored synthetic JSON. The current unit
suite exercises exact matches, nested blocks, malformed input, ambiguous resources, instances, nested modules, privacy, budgets and CLI behavior.

`tests/fixtures/terraform-modules` holds a real plan generated by Terraform 1.10.5 from
the configuration next to it, using only `terraform_data` and no cloud account. Its full
edge set is asserted. Regenerate it by applying the default configuration locally and
exporting a plan with `-var gen=2`.

`tests/fixtures/azurerm` holds plans generated by Terraform 1.10.5 and azurerm 5.16.0
from a small network, reduced to structure, names and tags. Other versions of Terraform
are not yet validated with a cloud provider.

[`check_versions.py`](../scripts/check_versions.py) applies the configuration of
`terraform-modules` with OpenTofu 1.12 and 1.13, and with Terraform 1.5.7, 1.8.5, 1.14.9 and
1.17.3, and requires the same review that the plan of Terraform 1.10.5 gives. It does the same with the
graph of `tests/fixtures/terraform-graph`, because each version writes it in its own way. It does not use a cloud provider.
