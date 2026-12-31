# Dependency evidence — report contract 0.2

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
- Moved or deposed objects, unsupported modes/operations, ambiguous addresses and
  resources without a matching declaration are not mapped.
- Configuration expressions, `count`/`for_each` expressions and explicit `depends_on`
  entries are considered, including those of module calls and outputs. Module inputs
  and outputs are followed across nested modules to the resources behind them.
- A reference to a whole resource, or with a key Terraform does not export (such as
  `count.index`), links to all known instances. This can over-report.
- Terraform omits expansion expressions such as `toset(["a"])`, so instance keys are
  taken from the planned changes and not checked against the configuration.
- Local values cannot be resolved: Terraform exports references to `local.x` but not
  its definition. References inside `dynamic` blocks, and lifecycle rules such as
  `replace_triggered_by`, are absent from the JSON plan and cannot be detected or counted.
- Resource attribute values, provisioners, provider configuration,
  state dependencies and live discovery are not evaluated.
- Missing configuration is not an empty dependency graph; it is unavailable.
- An expression's literal constant values are never traversed for evidence.

## Output

The existing scan report remains schema version 0.1. The optional
`dependency_graph` object has its own schema version 0.2.

| Field | Meaning |
| --- | --- |
| `status` | `partial` for available root configuration; `not_available` otherwise |
| `scope` | `module_and_instance_configuration_evidence` |
| `plan_incomplete` | Parent scan cannot confirm completeness within its own scope |
| `nodes` | Mapped resource indices and operations, addresses only by opt-in |
| `edges` | Sorted unique dependent-to-dependency pairs, with sorted evidence kinds |
| `unmapped_resource_count` | Plan change entries not represented as graph nodes |
| `unresolved_reference_groups` | Nonempty examined groups with no resolved non-self target |
| `unmatched_reference_entries` | Examined entries without an exact non-self eligible target |
| `unresolved_local_references` | Examined references to local values, a known blind spot |
| `invalid_reference_groups` | Malformed reference groups encountered |
| `budget_exhausted` | Reference or edge processing limit was reached |
| `limitations` | Non-runtime scope and coverage caveats |

Each edge has `dependent_index`, `dependency_index`, and an `evidence` array.
Possible evidence kinds are `configuration_reference` (same module),
`module_reference` (reached through a module input, output or expansion) and
`explicit_depends_on`. A pair may have several.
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
exporting a plan with `-var gen=2`. Plans from cloud providers and other Terraform or
OpenTofu versions are not yet validated.
