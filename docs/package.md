# AndesOps

AndesOps reads a Terraform plan and tells you **what changes, what depends on it and what to
check** before you approve it. Reviews work offline, without cloud credentials, and send nothing.

Renaming a virtual network looks like a one-word change. This is part of what AndesOps says:

```text
HIGH
  - azurerm_virtual_network.lab: replace (delete first)
    Will be replaced and 3 resources depend on it. [AO-RISK-001]
    Cause: name cannot be changed in place.
    Check: Review the resources that depend on it and plan for their interruption.
```

## Use it

In a folder with your Terraform configuration:

```bash
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
andesops scan --plan plan.json --format text --include-addresses
```

Plans can contain secrets. Do not commit or publish `tfplan` or `plan.json`.

| Command | What it does |
| --- | --- |
| `andesops scan` | Reviews a plan |
| `andesops inventory` | Saves what exists in Azure, to show who uses what you delete. See the [guide](https://github.com/AndesOps/andesops/blob/main/docs/azure-inventory.md) |
| `andesops explain AO-AZURE-101` | Says why a rule matters and what to check |
| `andesops init` | Writes the policy of your team from three questions |

The general rules work with any provider. There are specific rules for Azure (`azurerm` and
`azapi`) and Microsoft Entra ID (`azuread`).

**This is an alpha version.** Options and reports can change. In a pipeline, install an exact
version: a new one can have more rules.

## Learn more

- [Getting started](https://github.com/AndesOps/andesops-docs/blob/main/docs/getting-started.md)
- [Rules](https://github.com/AndesOps/andesops/blob/main/docs/rules.md)
- [Policies](https://github.com/AndesOps/andesops-docs/blob/main/docs/policies.md)
- [GitHub action](https://github.com/AndesOps/andesops-action)
- [Report a wrong, missing or noisy warning](https://github.com/AndesOps/andesops/issues)

Apache License 2.0.
