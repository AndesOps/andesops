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

1. `plan.py` reads the plan and keeps only what the rules need, never attribute values.
2. `dependencies.py` builds the graph, and `impact.py` follows it to the dependents.
3. `risk.py` applies the rules. The Azure ones are in `azure.py` (what a type is for),
   `settings.py`, `protection.py`, `capacity.py` and `exposure.py` (what a change weakens), and
   `reach.py` (what a control acts on). `entra.py` has the rules of Microsoft Entra ID, and
   `azapi.py` gives the resources of azapi their azurerm names. For a new rule of these providers,
   add a real change to `scripts/check_real_plans.py`.
4. `policy.py` applies the decisions of the team.
5. `text.py` and `markdown.py` write the review.

The same plan and policy always give the same review. Missing evidence raises attention.

## Add or change a rule

1. Add the rule and its recommendation, with tests for the change that it reports, the
   opposite change, and an unknown value.
2. Check attribute names against the provider schema. Prefer a plan written by Terraform,
   without values, as a fixture.
3. Describe it in [`docs/rules.md`](docs/rules.md) and
   [`docs/risk-assessment.md`](docs/risk-assessment.md). A test compares them with the code.

## Pull requests

Work in a branch and use [conventional commits](https://www.conventionalcommits.org/). Explain
the scope, the risk, how you verified it and what you did not verify. The owner reviews and
merges.
