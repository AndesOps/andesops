# Potential impact — report contract 0.1

## Scope

AndesOps estimates **potential** affected resources by walking the observed
configuration dependency graph. It does not infer actual service traffic,
availability, outage likelihood, cost, severity or production risk.
The [dependency evidence contract](dependency-graph.md) defines the intentionally
narrow root-module singleton scope. Missing graph evidence is not evidence of
independence.

Use `andesops scan --plan plan.json --impact`. The flag implies
`--dependencies`; the default scan and dependency-only reports remain unchanged.
The impact object is additive and does not alter the destructive-change gate.

## Seeds and traversal

A seed is a managed resource change with operation create, update, delete,
either replacement order, forget, or create-then-forget. Forget means a change in
management ownership, not necessarily destruction. Read/no-op operations,
including moves without other changes, do not seed impact. Ambiguous, moved,
deposed, indexed, removed-from-configuration and other unmapped seeds remain
visible as not mapped, subject to the report's seed budget.

The dependency graph points from a dependent to its dependency. The impact
walk uses the reverse relationship: a changed dependency can potentially affect
its dependents. Breadth-first search selects one shortest path, breaking equal
length ties by ascending resource index. It visits each target once per seed and
does not return the seed as its own target. Independent components and upstream
dependencies are not added simply because they are in the same plan.

A separate, iterative topological traversal detects cycles within the observed
graph, including disconnected components. It does not identify the cycle members
or claim the configuration is invalid. Unknown relationships can hide other cycles.

## Output

`impact_analysis` has its own schema version 0.1.

| Field | Meaning |
| --- | --- |
| `status` | `partial` if graph evidence is available, otherwise `not_available` |
| `scope` | `observed_configuration_reachability` |
| `plan_incomplete` | Existing plan classifier reported incomplete analysis |
| `graph_budget_exhausted` | Dependency graph hit its separate processing budget |
| `cycle_observed` | True/false for observed graph, null if graph unavailable |
| `seed_count` | All qualifying managed change entries |
| `reported_seed_count` | Seeds included in the report |
| `mapped_reported_seed_count` | Included seeds represented in the observed graph |
| `unmapped_seed_count` | All qualifying seeds absent from the graph, including omitted ones |
| `omitted_seed_count` | Qualifying seeds omitted due to traversal or output budgets |
| `affected_pair_count` | Reported seed-target relationships, not number of unique targets |
| `unique_potentially_affected_resource_count` | Distinct resource indices among reported targets |
| `traversal_steps` | Adjacency entries examined during seed walks |
| `budget_exhausted` | A seed, pair or traversal budget stopped further work |
| `depth_limited` | At least one reported seed hit the hop limit with unseen neighbors |
| `seeds` | Ordered per-seed results with operation, status and truncation flags |

Each reported seed contains its resource index and operation,
`status` (`partial` or `not_mapped`), `depth_limited`, `budget_limited`, and
`potentially_affected`. Each target includes its resource index, its planned
operation, distance in observed edges, relationship (`direct` at distance 1,
otherwise `transitive`), and `evidence_path`.

Each path step repeats the corresponding dependency edge with its
`dependency_index`, `dependent_index`, and evidence kinds. Steps are listed
from the seed toward the target; the final dependent is the target resource.
These are paths over observed configuration evidence, not proofs of propagation.

### Example

For the synthetic fixture, node 2 (virtual network update) has potential targets
3 (subnet, distance 1) and 4 (network interface, distance 2). Node 3 (subnet
replacement) also has node 4 as a direct target. The result reports three
seed-target pairs and two distinct potentially affected resources.

## Privacy and resource bounds

Resource indices are only stable in a single plan. The default report contains
no addresses or values. `--include-addresses` adds addresses for seeds and
targets; evidence paths remain index-only. Treat raw plans and opt-in addresses
as sensitive.

Report at most 1,000 seeds and 10,000 seed-target pairs; visit at most 100,000
adjacency entries across seed walks and traverse at most 16 hops per seed.
A separate cycle check is linear in observed graph nodes and edges. Traversal
budgets produce explicit truncation flags, and known partial paths are retained.
Counts describe emitted evidence only; they are never estimates of the total
blast radius.

There is no new blocking policy. A plan with no reported affected targets can
still be unsafe. A nonzero result does not confirm an outage or give a probability.

## Validation status

Tests use a hand-authored synthetic Azure plan and constructed graphs for
branching, alternate paths, cycles, disconnected components, privacy, missing
configuration, and budget boundaries. Actual Terraform-generated plan validation
and coverage of modules and indexed resources are outstanding.
