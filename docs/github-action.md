# GitHub Action

Reviews a Terraform plan in a workflow and writes the result as a comment in the pull request.
Later runs update the same comment.

```yaml
name: Terraform review
on: pull_request

permissions:
  contents: read
  pull-requests: write

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: hashicorp/setup-terraform@v3
        with:
          terraform_wrapper: false
      # Sign in to your cloud provider here, with read-only access.
      - run: |
          terraform init -input=false
          terraform plan -input=false -out="$RUNNER_TEMP/tfplan"
          terraform show -json "$RUNNER_TEMP/tfplan" > "$RUNNER_TEMP/plan.json"
      - uses: AndesOps/andesops@v0.1.0-alpha.5
        with:
          plan: ${{ runner.temp }}/plan.json
          fail-on: high
```

| Input | Default | Meaning |
| --- | --- | --- |
| `plan` | required | Path to the plan as JSON |
| `fail-on` | none | Fail at or above `high` or `medium` [attention](risk-assessment.md) |
| `policy` | none | Path to a [policy file](policy.md) |
| `include-addresses` | `false` | Show resource names |
| `comment` | `true` | Write the review as a pull request comment |
| `name` | none | Separates several reviews in one pull request, such as `dev` and `prod` |
| `github-token` | job token | Used only to write the comment |

The outputs are `attention` and `decision`. The review is always added to the job summary. If
the policy blocks the plan, the comment is written first and the step fails afterwards.

## Security

- The analysis is offline. Only the comment uses the network, through the GitHub API.
- Resource names are hidden by default, because everyone who can read the repository can read
  the comment. Attribute values are never shown.
- Keep the plan outside the repository folder, and do not upload it as an artifact.
- Pull requests from forks get a read-only token, so the comment is skipped with a warning and
  the review stays in the job summary. Do not switch to `pull_request_target` to avoid this:
  running Terraform on code from a fork with your credentials lets that code use them.
- Terraform runs code from the pull request, such as providers and external data sources. Give
  the job read-only cloud access.
- A policy file read from the pull request can be weakened by its author. See
  [how to protect it](policy.md#protect-the-policy).

It works on Linux runners. Windows and macOS runners were not tested.
