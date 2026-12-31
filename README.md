# AndesOps

**Understand the impact before you deploy.**

Infrastructure change intelligence for Terraform and cloud infrastructure.

AndesOps is in private development. The core is an offline, deterministic Terraform JSON plan classifier with optional
dependency evidence and potential-impact analysis, not an outage predictor or a
full security scanner.

## Quickstart

Requires Python 3.12 or later.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
terraform plan -out=tfplan
terraform show -json tfplan > tfplan.json
andesops scan --plan tfplan.json
```

For a reproducible example without cloud credentials:

```bash
andesops scan --plan tests/fixtures/synthetic.plan.json
andesops scan --plan tests/fixtures/synthetic.plan.json --fail-on-destructive
```

The optional gate is deliberately narrow: it blocks explicit delete and replacement
operations, including either replacement order. Forget operations are reported
separately, as they remove infrastructure ownership rather than deleting it.

| Exit code | Meaning |
| --- | --- |
| 0 | Advisory analysis finished, or selected policy passed |
| 2 | Explicit destructive-change policy blocked the plan |
| 3 | Invalid input, unsupported operation or incomplete plan |

Command-line syntax errors also use argparse's standard exit code 2.

A pass is **not** a claim that a deployment is safe. Unsupported operations,
unconfirmed completeness, planning errors and deferred changes fail closed.
A plan without explicit resource changes is indeterminate; support for
version-specific empty plans will be verified using real Terraform fixtures.

Resource values are never emitted in reports. Resource addresses are excluded
by default; `--include-addresses` explicitly opts in and may expose identifiers.
Never publish raw Terraform plans or state, even if marked sensitive.

## Dependency evidence (experimental)

```bash
andesops scan --plan tests/fixtures/dependencies.plan.json --dependencies
```

The opt-in flag adds a versioned `dependency_graph` object without changing the
default report or gate semantics. An edge points from a dependent resource index
to a dependency resource index; its evidence identifies a direct configuration
reference or an explicit `depends_on` entry when present. It is **not** proof of
runtime connectivity, failure propagation or a future outage.

The initial scope is limited to uniquely matched, unindexed root-module resource
declarations in the plan. Indexed, moved, deposed, duplicate and child-module
resources are not mapped; locals, variables, module outputs, dynamic blocks and
prior-state relationships are not resolved. Exact equality is used rather than
guessing from reference prefixes. Terraform may emit redundant traversal entries,
so unmatched entries are not a count of missing dependencies. The graph is always
partial when configuration is available, and otherwise reports not available.

The synthetic fixture models a resource group, virtual network, subnet and network
interface. It does not contact Azure or provision resources. Real Terraform-generated fixtures and broader dependency coverage remain future work.

See [dependency evidence contract](docs/dependency-graph.md).

## Potential impact (experimental)

```bash
andesops scan --plan tests/fixtures/dependencies.plan.json --impact
andesops scan --plan tests/fixtures/dependencies.plan.json --impact --include-addresses
```

The opt-in flag also enables dependency evidence, then traverses the observed
graph from a changed managed resource toward its dependents. It reports direct
and transitive reachability with one deterministic shortest evidence path per
seed and affected resource. The result is always partial or unavailable, never a
claim of complete runtime impact or a prediction of an incident.

For the synthetic Azure fixture, a virtual network update reaches the subnet
directly and the network interface transitively; a subnet replacement reaches
the interface directly. The report deduplicates targets across paths and
reports both seed-target pair counts and distinct affected resource counts.

See the [impact report contract](docs/impact-analysis.md) for scope, evidence,
budgets and interpretation. The existing destructive-change gate is unchanged.

## Package distribution (private preview)

The release pipeline builds and validates a Python wheel and source archive.
See [release and installation instructions](docs/releases.md). No public release
or PyPI package is currently available.

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
python -m pip install -e '.[dev]'
ruff check src
mypy src
```

## Roadmap

- Foundation: plan classification, CLI, synthetic fixtures and CI.
- Dependency intelligence: initial root-module graph and bounded transitive impact.
- Validate actual Terraform-generated plans and expand dependency coverage.
- Azure risk rules: evidence-based checks with explicit coverage.
- CI adapters and verified Terraform/OpenTofu compatibility.

See [architecture decision 0001](docs/adr/0001-offline-core.md).
No live cloud API calls or deployment operations are implemented.

Licensing and public distribution are pending owner approval.
