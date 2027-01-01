# Azure coverage

The 1115 resource types of azurerm 5.16.0 were reviewed one by one. This page says what
AndesOps knows about them.

| Level | Types | What it gives |
| --- | --- | --- |
| [General rules](risk-assessment.md#general-rules) | all 1115 | Deletion, replacement, updates and dependents |
| Known role | 488 | What is lost if the resource is deleted, replaced or added |
| Known settings | 228 | Whether a change weakens access, encryption, copies, logs or protections, opens ports or reduces capacity |
| Role or settings | 582 | At least one specific rule |

## Roles

| Role | Types | Meaning |
| --- | --- | --- |
| Data | 131 | Can hold data that is lost with it |
| Network rules | 136 | Filter, route, connect or resolve the traffic of another resource |
| Network services | 37 | Carry or resolve traffic themselves |
| Access | 63 | Grant access or define who signs in |
| Identities | 2 | Receive access |
| Protection | 36 | Back up, replicate or protect another resource |
| Oversight | 69 | Monitor, audit or govern other resources |
| Encryption keys | 12 | Choose the encryption key of another resource |

Management locks and resource groups are also recognized. The names are in
[`resource_types.py`](../src/andesops/rules/azure/resource_types.py).

## Types without a role

The other 533 types use the general rules only, on purpose. Most of them are parts of a larger
resource, such as the datasets of a data factory or the tags of an API, or their importance
depends on their use, such as a virtual network, a web app or a network interface. The
dependents that AndesOps observes say more about them than their type.

A role is a judgment from the name and the documentation of each type, not a statement of the
provider. Report a wrong or missing one with an issue.

This page counts the types of azurerm. The same rules apply to
[azapi](risk-assessment.md#resources-of-azapi), and
[Microsoft Entra ID](risk-assessment.md#microsoft-entra-id-rules) has its own.

## New provider versions

A type that a later version adds uses the general rules until it is reviewed. The list of
reviewed names is in [`types.txt`](../tests/fixtures/azurerm/types.txt), and a test checks that
every type named by a rule is in it.
