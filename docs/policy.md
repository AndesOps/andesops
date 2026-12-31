# Team policy — report contract 0.1

`andesops scan --plan plan.json --policy andesops.toml` applies the rules of a team. See the
[example](../examples/andesops.toml).

| Key | Meaning |
| --- | --- |
| `version` | Required, always `1` |
| `fail_on` | Block changes at or above this [attention](risk-assessment.md): `high` or `medium` |
| `[[deny]]` | Always block matching changes, whatever their attention |
| `[[accept]]` | Let matching changes pass `fail_on` until a date |

## Rules

Every rule needs a `name`. All the conditions in a rule must match:

- `operations`: any of `create`, `update`, `delete`, `replace`, `forget`.
- `types`: resource types, such as `azurerm_mssql_*`.
- `addresses`: resource addresses, such as `module.production.*`.

`*` matches any text, including dots and brackets; every other character is literal. A deny
rule needs at least one condition.

An exception also needs `operations`, `addresses`, a `reason` and an `expires` date, so that
it stays narrow and temporary. It is valid through that date in UTC, compared with the time
recorded in the plan. The same plan and policy therefore always give the same result.
Without a plan time (Terraform before 1.5), exceptions do not apply.

An exception never overrides a deny rule, `--fail-on-destructive` or an incomplete plan. If
the file and `--fail-on` differ, the strictest threshold is used. An invalid policy, or one
that blocks nothing, returns exit code 3.

## Output

| Field | Meaning |
| --- | --- |
| `blocked` | Whether this policy blocks the plan |
| `denied` | Matches of deny rules |
| `above_threshold` | Changes that reach `fail_on` without an active exception |
| `accepted` | Changes that reach `fail_on` and the exception that covers them |
| `inactive_exceptions` | Exceptions that expired, or that a plan without a time cannot use |

Rule names appear in the report. Reasons stay in the file.

## Protect the policy

Anyone who can edit the policy in a pull request can also weaken it. Require review for that
file, for example with CODEOWNERS, or load it from a protected branch or repository.
