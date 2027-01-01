# Contributing

Open an issue about what was wrong, missing or noisy. Use synthetic or sanitized examples:
never share credentials, real customer plans or material of your employer.

## Prepare the project

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -e '.[dev]'
python -m unittest discover -s tests
ruff check src
mypy src
```

The package has no runtime dependencies. Discuss a new one in an issue first.

Your contribution is published under the [Apache License 2.0](LICENSE) of the project, and you keep
your rights over it. Send only what you are allowed to share.

## How it works

The code is in `src/andesops`, and each folder has one job:

| Folder | What it does |
| --- | --- |
| `terraform/` | Reads the plan and builds the dependency graph. It keeps only what the rules need, never attribute values. |
| `rules/` | Decides what deserves attention in one resource. `checks.py` picks the rules of its provider. |
| `rules/azure/` | Rules of azurerm. `azapi.py` gives the resources of azapi their azurerm names. |
| `inventory/` | Saves and reads what exists in Azure. Only `azure_cli.py` starts another program, and `relations.py` says which type needs which. |
| `review/` | Follows the graph to what a change reaches, and assigns the attention. |
| `output/` | Writes the review as text or Markdown, without any analysis. |

Outside the folders, `cli.py` has the commands, `analysis.py` builds the report, `policy.py` applies
the decisions of the team, and `init.py` writes the first policy.

Imports go in one direction: `rules` and `inventory` use no other folder, `terraform` uses `rules`,
`review` uses the three, and `output` comes last. A test checks it. The rules of a new provider go
in `rules/`, in a folder of their own when they need several files.

The same plan, policy and inventory always give the same review. Missing evidence raises attention.

## Add or change a rule

1. Add the rule and its recommendation, with tests for the change that it reports, the
   opposite change, and an unknown value.
2. Check attribute names against the provider schema. Prefer a plan written by Terraform,
   without values, as a fixture.
3. For azapi and Microsoft Entra ID, add a real change to `scripts/check_real_plans.py`.
4. Describe it in [`docs/rules.md`](docs/rules.md) and
   [`docs/risk-assessment.md`](docs/risk-assessment.md). A test compares them with the code,
   and with the copy of the guide in `src/andesops/rules/guide.py`.

## Pull requests

Work in a branch and use [conventional commits](https://www.conventionalcommits.org/). Explain
the scope, the risk, how you verified it and what you did not verify. The owner reviews and
merges.
