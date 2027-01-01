<p align="center">
  <img src="assets/banner.svg" alt="AndesOps: understand the impact before you deploy" width="100%">
</p>

<p align="center">
  <a href="https://github.com/AndesOps/andesops/actions/workflows/ci.yml"><img src="https://github.com/AndesOps/andesops/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <a href="https://github.com/AndesOps/andesops/releases"><img src="https://img.shields.io/github/v/release/AndesOps/andesops?include_prereleases&label=version&color=f28c38" alt="Latest version"></a>
  <img src="https://img.shields.io/badge/python-3.12%2B-134152" alt="Python 3.12 or later">
  <img src="https://img.shields.io/badge/runtime%20dependencies-0-134152" alt="No runtime dependencies">
</p>

<p align="center">
  <a href="#try-it">Try it</a> ·
  <a href="#what-it-tells-you">What it tells you</a> ·
  <a href="#use-it-in-a-pipeline">Pipelines</a> ·
  <a href="docs/rules.md">Rules</a> ·
  <a href="https://github.com/AndesOps/andesops-docs">Guides</a>
</p>

# AndesOps

AndesOps reads a Terraform plan and tells you **what changes, what depends on it and what to
check** before you approve it. It works offline, without cloud credentials.

## Why

Renaming a virtual network looks like a one-word change, and Terraform summarizes it as
`4 to add, 4 to destroy`. This is part of what AndesOps says about that plan:

```text
HIGH
  - azurerm_virtual_network.lab: replace (delete first)
    Will be replaced and 3 resources depend on it. [AO-RISK-001]
    Cause: name cannot be changed in place.
    Check: Review the resources that depend on it and plan for their interruption.
```

Opening SSH to the internet is even easier to miss: Terraform only says `1 to change`.

> [!NOTE]
> **Alpha.** It is tested on Linux and Windows with Terraform 1.5 to 1.17, without a cloud
> provider. With Azure, it was tested with Terraform 1.10.5, azurerm 5.16.0 and
> a small group of free resources.
> Options and reports can change between versions.

## Try it

You need Python 3.12 or later. These commands use an example plan, so you do not need Terraform
or a cloud account.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install andesops
curl -fsSLo plan.json https://raw.githubusercontent.com/AndesOps/andesops/v0.1.0-alpha.11/tests/fixtures/azurerm/rename.plan.json
andesops scan --plan plan.json --format text --include-addresses
```

With your own configuration:

```bash
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
andesops scan --plan plan.json --format text --include-addresses
```

To know more about a rule of the review, without opening the documentation:

```bash
andesops explain AO-AZURE-101
```

> [!WARNING]
> Plans can contain secrets. Do not commit or publish `tfplan` or `plan.json`.

The [getting started guide](https://github.com/AndesOps/andesops-docs/blob/main/docs/getting-started.md)
explains each step. To check the download first, see [how to verify a release](docs/releases.md).

## What it tells you

| Question | Answer |
| --- | --- |
| **What deserves attention?** | Every change is high, medium or low, with the [rule](docs/rules.md) that decides it, the cause and what to check |
| **What depends on it?** | References across modules, `count`, `for_each`, moved resources and the prior state in the plan |
| **What does it mean in Azure?** | Lost data, open ports, public access, weaker encryption, shorter backups, smaller sizes and deleted protections. See the [coverage](docs/azure-coverage.md) |
| **Who else uses it in Azure?** | With a saved [inventory](docs/azure-inventory.md), the machines, applications, private endpoints and other resources that use what you delete and your Terraform does not show |
| **Who can get in?** | Administrator roles, permissions of applications and weaker sign-in policies in Microsoft Entra ID, formerly Azure AD. See the [rules](docs/risk-assessment.md#microsoft-entra-id-rules) |
| **Is it critical for us?** | A [policy file](docs/policy.md) says what must not fail, what is always blocked, how much each rule matters and which exceptions are accepted until a date |

### The three levels

| Level | Meaning | Examples |
| --- | --- | --- |
| 🔴&nbsp;**High** | Stop and check before approving | Replace something in use, delete a database, open SSH to the internet |
| 🟠&nbsp;**Medium** | Review it | Update a firewall rule, keep backups for less time |
| 🟢&nbsp;**Low** | Usually expected | A new resource, a change of tags |

A level is a priority given by published rules. It is not a probability or a prediction.

## How it works

```mermaid
flowchart LR
    A[Terraform plan] --> B[Changes]
    A --> C[Dependencies]
    B --> D[Rules]
    C --> D
    P[Team policy] --> D
    I[Azure inventory<br>optional] --> D
    D --> E[Review]
    E --> F[Terminal]
    E --> G[Pull request]
    E --> H[Pipeline gate]
```

Everything comes from files that you save. `andesops scan` does not run Terraform, call Azure or send
data anywhere, and the same files always give the same review.

### Find the dependencies that the plan leaves out

The plan does not say what a resource uses through `locals` or a `dynamic` block. The graph of
Terraform does:

```bash
terraform graph > graph.dot
andesops scan --plan plan.json --graph graph.dot --format text --include-addresses
```

It is optional, and works [without an account](docs/dependency-graph.md#the-graph-of-terraform).

### See what your Terraform does not know

Another team can use your database or your storage account without you knowing it. Save what exists in
Azure, and add it to the review:

```bash
andesops inventory --save azure.json
andesops scan --plan plan.json --inventory azure.json --format text --include-addresses
```

The first command uses your own session of the Azure CLI, and only reads. The [guide](docs/azure-inventory.md)
explains the permissions, the privacy and **which connections Azure does not know**.

## Use it in a pipeline

It is advisory by default. To stop a pipeline, choose a level, a policy or both. `andesops init` writes your first
policy from three questions.

```bash
andesops scan --plan plan.json --fail-on high
andesops scan --plan plan.json --policy andesops.toml
```

| Exit code | Meaning |
| --- | --- |
| 0 | The review finished, or the selected policy passed |
| 2 | The selected policy blocks the plan, or the command is not valid |
| 3 | The plan, the policy or the inventory is invalid, incomplete or not supported |

- **GitHub Actions:** [`andesops-action`](https://github.com/AndesOps/andesops-action) writes
  the review as a comment in the pull request.
- **Azure Pipelines:** [`andesops-azure-devops`](https://github.com/AndesOps/andesops-azure-devops)
  does the same in Azure Repos. Its comment was not tested in a real organization yet; the
  command, installed with `pip`, was.
- **Example:** [`andesops-labs`](https://github.com/AndesOps/andesops-labs/tree/main/azure)
  plans, reviews and applies a real Azure network with manual approval.

## What it does not do

It does not predict outages, and low attention does not mean that a change is safe. It sees
only what is in the plan: not resources created by hand or by another configuration. When
evidence is missing, attention goes up instead of down.

Attribute values never appear in a report. Resource names appear only with
`--include-addresses`.

## OpenTofu and Terraform before 1.8

These versions do not record whether a plan is complete, so AndesOps asks you to confirm it with
`--opentofu`. Do not use this option with a plan limited by `-target` or `-exclude`:

```bash
tofu plan -out=tfplan
tofu show -json tfplan > plan.json
andesops scan --plan plan.json --opentofu --format text --include-addresses
```

Without the option, the review ends with code 3. Every change of AndesOps is tested with
OpenTofu 1.12 and 1.13, and with Terraform from 1.5 to 1.17, without a cloud provider.

## Documentation

| Page | Content |
| --- | --- |
| [Rules](docs/rules.md) | Why each rule matters and what to do |
| [Review attention](docs/risk-assessment.md) | How the level is decided, exact conditions and report fields |
| [Policy](docs/policy.md) | Critical resources, blocking rules, adjustments and exceptions |
| [Azure coverage](docs/azure-coverage.md) | Which resource types are recognized |
| [Dependencies](docs/dependency-graph.md) and [impact](docs/impact-analysis.md) | What is followed, limits and report fields |
| [Releases](docs/releases.md) | Verify and install a version |
| [Design decisions](docs/adr) | Why it is offline and based on rules |

These pages describe the `main` branch. For a published version, open its tag. The
[changelog](CHANGELOG.md) lists the differences.

## Contribute

The most useful contribution is to try it on a plan of your own and tell us what was wrong,
missing or noisy. See [how to contribute](CONTRIBUTING.md) and
[how to report a security problem](SECURITY.md).

## License

[Apache License 2.0](LICENSE). You can use, change and share it, also in a company. If you
share it, include the license, keep the notices and say which files you changed. It comes without
warranty.
