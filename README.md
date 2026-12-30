# AndesOps

**Understand the impact before you deploy.**

Infrastructure change intelligence for Terraform and cloud infrastructure.

AndesOps is in private development. This first increment is an offline, deterministic
Terraform JSON plan classifier, not an outage predictor or a full security scanner.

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

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
python -m pip install -e '.[dev]'
ruff check src
mypy src
```

## Roadmap

- Foundation: plan classification, CLI, synthetic fixtures and CI.
- Dependency intelligence: conservative graph with provenance.
- Azure risk rules: evidence-based checks with explicit coverage.
- CI adapters and verified Terraform/OpenTofu compatibility.

See [architecture decision 0001](docs/adr/0001-offline-core.md).
No live cloud API calls or deployment operations are implemented.

Licensing and public distribution are pending owner approval.
