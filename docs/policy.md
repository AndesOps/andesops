# Team policy — report contract 0.1

`andesops scan --plan plan.json --policy andesops.toml` applies the rules of a team. See the
[example](../examples/andesops.toml).

To write the first one, answer three questions: what must not fail, whether a pipeline can delete
data, and when it must stop. An existing file is never changed:

```bash
andesops init
```

| Key | Meaning |
| --- | --- |
| `version` | Required, always `1` |
| `fail_on` | Block changes at or above this [attention](risk-assessment.md): `high` or `medium` |
| `[[critical]]` | Resources that must not fail; their changes need more attention |
| `[[deny]]` | Always block matching changes, whatever their attention |
| `[[accept]]` | Let matching changes pass `fail_on` until a date |
| `[[adjust]]` | Raise or lower the attention of some rules |

## Rules

Every rule needs a `name`. All the conditions in a rule must match:

- `operations`: any of `create`, `update`, `delete`, `replace`, `forget`.
- `types`: resource types, such as `azurerm_mssql_*`. Except in exceptions, they also match the
  [azapi](risk-assessment.md#resources-of-azapi) resources with the same meaning.
- `addresses`: resource addresses, such as `module.production.*`.

`*` matches any text, including dots and brackets; every other character is literal. A deny
rule needs at least one condition.

## Critical resources

A plan does not say which resources are important, so the team declares it with
`[[critical]]` rules, which use `types` and `addresses`. Rule `AO-RISK-009` then applies:

| Change | Attention |
| --- | --- |
| Update of a critical resource | medium |
| Any other change of a critical resource that was medium | high |
| Change of something that a critical resource depends on, or that acts on it | unchanged, with the reason |
| New resource, or only tags or descriptions | unchanged |

A network control acts on resources that do not depend on it: a security rule belongs to a
group, and an association applies the group to a subnet. AndesOps follows these controls to
what they act on, and to what depends on it:

| Control | Acts on |
| --- | --- |
| Security rules, routes, NAT and firewall rules | The subnets, interfaces and services that receive them |
| Private DNS zones and DNS forwarding | The networks linked to them |
| A DNS record | Its zone, and the resource that it leads to |
| A peering or a virtual hub connection | The networks that it joins |
| Rules, probes and pools of a load balancer | The balancer and the machines behind that pool |
| Private endpoints, Traffic Manager endpoints and Front Door origins | The service that they lead to |

A record does not act on the other records of its zone, and a load balancer rule does not act
on the pools of other rules. AndesOps knows these links only when one resource refers to
another in the configuration; it does not find an address or an identifier written as text.

A policy with only critical rules blocks nothing: add `fail_on` or a deny rule, or use
`--fail-on`. A critical rule that matches no resource is reported, because its pattern may
be wrong; this is normal if the plan belongs to another environment.

Critical and deny rules also match the address that a resource had before a `moved` block.
Exceptions match only the current one.

## Adjust the rules

The attention of each rule is a starting point for any team. Change it where yours knows better:

```toml
[[adjust]]
name = "Development can use passwords"
rules = ["AO-AZURE-106", "AO-AZURE-111"]
addresses = ["module.development.*"]
attention = "low"
reason = "It has no real data and is not reachable from the internet."

[[adjust]]
name = "Nobody opens production"
rules = ["AO-AZURE-102"]
addresses = ["module.production.*"]
attention = "high"
reason = "Agreed with the security team."
```

- `rules` and `reason` are required. Write the complete [identifiers](rules.md): one that does
  not exist is an error, so that a typing mistake is never silent.
- Without `operations`, `types` or `addresses`, it applies to every change.
- If several match, the highest attention counts, in any order.
- **Nothing is hidden.** The review keeps the reason and adds, for example, `Adjusted by
  "Development can use passwords": AO-AZURE-106 is low instead of medium in 1 change`.
- A change can have several reasons, and the highest one decides. Lowering `AO-AZURE-001` does
  not lower `AO-RISK-003`, which also reports the deletion.
- Deny rules do not use the attention, so they still block. `AO-RISK-009` cannot be adjusted:
  change the `[[critical]]` rule instead.

Use an adjustment for what is always true, and an exception for one change with an end date.

## Exceptions

An exception also needs `operations`, `addresses`, a `reason` and an `expires` date, so that
it stays narrow and temporary. It is valid through that date in UTC, compared with the time
recorded in the plan. The same plan and policy therefore always give the same result.
Without a plan time (Terraform before 1.5), exceptions do not apply.

An exception never overrides a deny rule, `--fail-on-destructive` or an incomplete plan. If
the file and `--fail-on` differ, the strictest threshold is used. An invalid policy, or one
without any effect, returns exit code 3.

## Output

| Field | Meaning |
| --- | --- |
| `blocked` | Whether this policy blocks the plan |
| `denied` | Matches of deny rules |
| `above_threshold` | Changes that reach `fail_on` without an active exception |
| `accepted` | Changes that reach `fail_on` and the exception that covers them |
| `inactive_exceptions` | Exceptions that expired, or that a plan without a time cannot use |
| `adjusted` | Reasons whose attention the team changed, with the usual one |
| `critical` | Changes of critical resources and the rule that marks them |
| `unmatched_critical` | Critical rules that match no resource in the plan |

Rule names appear in the report. Reasons stay in the file.

## Protect the policy

Anyone who can edit the policy in a pull request can also weaken it. Require review for that
file, for example with CODEOWNERS, or load it from a protected branch or repository.
