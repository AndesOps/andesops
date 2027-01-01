# Review attention — report contract 0.2

`andesops scan --plan plan.json --risk` adds a `risk_assessment` object that orders
planned changes by how much review they deserve and gives the reason for each one.
Attention is a rule-based priority. It is not a probability, a score or a prediction,
and low attention does not mean that a change is safe. For why each rule matters and what to do,
see the [rules](rules.md).

## General rules

These apply to any provider.

| Rule | Attention | Condition |
| --- | --- | --- |
| `AO-RISK-001` | high | Deleted or replaced, with observed dependents that remain |
| `AO-RISK-002` | high | Deleted or replaced, and its dependents cannot be determined |
| `AO-RISK-003` | medium | Deleted or replaced, with no observed dependents |
| `AO-RISK-004` | medium | Leaves Terraform management without being deleted |
| `AO-RISK-005` | medium | Updated, with dependents that are observed or cannot be determined |
| `AO-RISK-006` | low | Updated, with no observed dependents |
| `AO-RISK-007` | low | Updated, and only `tags` or `tags_all` differ; in `azurerm` and `azuread`, also `description` or `notes` |
| `AO-RISK-008` | low | New resource |
| `AO-RISK-009` | medium or high | Affects a resource that the [policy](policy.md#critical-resources) marks as critical |

Dependents come from the [impact analysis](impact-analysis.md). Only managed resources
that are not deleted by the same plan are counted. Missing evidence raises attention
instead of lowering it: unmapped resources and exhausted budgets are undetermined.
The dependents of removed resources come from the prior state in the plan; if it does not
record the resource, they are undetermined.

Environments are considered only if the policy marks them as critical. Attribute values are
compared in memory only, to detect tag-only updates and the settings listed below. They are
never retained or reported: a report says that SSH opens to the internet, not from which
addresses.

## Azure rules

| Rule | Attention | Condition |
| --- | --- | --- |
| `AO-AZURE-001` | high | A type that can hold persistent data is deleted or replaced |
| `AO-AZURE-002` | high | A network, routing or DNS rule is deleted while its target remains, or a service that carries traffic is deleted or replaced |
| `AO-AZURE-003` | medium | Such a rule is added to something that may be in use, or updated |
| `AO-AZURE-004` | medium | An access grant or a managed identity is deleted or replaced |
| `AO-AZURE-005` | medium | Access is updated, or granted on something that may be in use |
| `AO-AZURE-006` | high | A management lock is deleted or replaced |
| `AO-AZURE-123` | high | Something is deleted or replaced, and the [Azure inventory](azure-inventory.md) shows resources that use it and the plan does not connect with it |
| `AO-AZURE-124` | high | Something is deleted or replaced, and the inventory shows resources inside it that the plan does not mention |
| `AO-AZURE-118` | high | A backup, replica or protection of another resource is deleted; medium for alerts, audits and policy assignments |

Every type of azurerm 5.16.0 was reviewed, and only those with a clear role are listed. See
the [coverage](azure-coverage.md). Other types use the general rules only. The
target of a rule is what it depends on, except resource groups. If no target is observed,
AndesOps assumes that it exists and is in use. When a rule is added or deleted together
with its target, the Azure rule does not apply.

A change can match several rules. The highest attention wins and all reasons are reported.

## Azure settings

These rules compare a setting before and after, and report only a change that weakens it.
Securing a resource, or leaving a weak setting as it was, reports nothing.

| Rule | Attention | Condition |
| --- | --- | --- |
| `AO-AZURE-101` * | high | A network security rule, or a NAT rule of Azure Firewall, opens a [dangerous port](#dangerous-ports) to the internet |
| `AO-AZURE-102` | high | Public network access is enabled; medium if its firewall denies by default, or for telemetry |
| `AO-AZURE-103` * | high | Anonymous access is enabled; medium if a storage account only starts to allow it |
| `AO-AZURE-104` | high | A built-in firewall stops denying by default, or allows any address |
| `AO-AZURE-105` * | high | A database firewall rule allows any address; medium if it allows all of Azure |
| `AO-AZURE-106` | medium | Access with keys, passwords or local accounts is enabled |
| `AO-AZURE-107` | medium | TLS versions older than 1.2 are accepted |
| `AO-AZURE-108` | medium | Connections without encryption are accepted |
| `AO-AZURE-109` | high | A virtual network or subnet loses address ranges, or a network loses inline subnets |
| `AO-AZURE-110` * | high | Owner or a role that can grant access is assigned; medium for Contributor |
| `AO-AZURE-111` | medium | Remote debugging, password publishing or plain FTP is enabled |
| `AO-AZURE-112` | medium | A managed identity is removed from a resource |
| `AO-AZURE-113` | medium | A layer of encryption is turned off, or your own encryption key is removed |
| `AO-AZURE-114` | medium | Backups, deleted data, logs or messages are kept for less time; high if a virtual machine stops being protected |
| `AO-AZURE-115` | medium | Fewer copies, zones, regions or replicas |
| `AO-AZURE-116` | medium | An alert, audit or log is turned off; high for alerts of severity 0 or 1 |
| `AO-AZURE-117` | high | A web or network firewall blocks less, immutability is reduced, or an app stops asking to sign in; medium for threat detection, DDoS plans, secure startup, default internet access of a subnet and secret values of API Management |
| `AO-AZURE-119` | medium | A smaller size or lower tier; fewer instances, units or processors; less storage; or a lower scaling limit |
| `AO-AZURE-120` | medium | A virtual machine or a flexible database server changes its size, which restarts it |
| `AO-AZURE-121` * | high | A network rule of Azure Firewall allows any source, destination and port; medium if an application rule lets any source reach any website |

Rules marked with * also apply to new resources. The others do not, because Azure enables
several of these settings by default and every new resource would be reported; use a static
scanner for that.

If Terraform does not know the new value yet, or it is no longer set and its default is not
certain, the rule reports medium attention and says that it cannot be determined. A setting
without a value before the change is not reported, because that is common after a provider
upgrade.

"The internet" includes any range wide enough to contain public addresses: shorter than /8 in
IPv4 or /7 in IPv6, after joining the ranges of the rule. Priorities are followed inside a
network security group. Separate `azurerm_network_security_rule` resources are read one by
one, so a denial in another rule is not considered.

## Resources of azapi

The provider `azapi` sends requests to the Azure API. AndesOps reads the type and the settings of
each request, and applies the rules of Azure as if the resource came from azurerm:

| Resource | How it is read |
| --- | --- |
| `azapi_resource`, `azapi_data_plane_resource` | Like the azurerm type with the same meaning |
| `azapi_update_resource` | Its settings are compared, but deleting it changes nothing in Azure: `AO-RISK-004` |
| `azapi_resource_action` | Only the action: its effect is not in the plan |

| Rule | Attention | Condition |
| --- | --- | --- |
| `AO-AZURE-122` | medium | `azapi_update_resource` is created, or `azapi_resource_action` runs, on something that already exists; high if the action is a deletion |

In azapi, the network security group and the route table of a subnet are part of its request, so
`AO-AZURE-002` also reports a subnet that is left without them.

It knows 443 types of the Azure API, and 468 of the 497 settings that the rules compare in them.
A type that is not known uses the general rules.

The provider makes no change when a property is only no longer written. If another property
changes at the same time, the effect depends on the service, and it is reported as unclear.

Known gaps: `sensitive_body` never appears in a plan; the rules inside
`Microsoft.Network/azureFirewalls` are not read; and settings that did not come from the request,
such as the ones changed by hand, are not in the plan.

## Microsoft Entra ID rules

These rules cover the provider `azuread`, for the service that was called Azure AD.

| Rule | Attention | Condition |
| --- | --- | --- |
| `AO-ENTRA-001` | high | A directory role that can take control of the directory is granted, such as Global Administrator; medium for the other roles that Microsoft marks as privileged, for one administrative unit, or if the plan does not say which role |
| `AO-ENTRA-002` | high | An application gets a Microsoft Graph permission that lets it give itself any access; medium for permissions that reach the data of the whole organization |
| `AO-ENTRA-003` | high | A conditional access policy is deleted, stops being enforced or asks for less; medium if it applies to fewer cases, sessions last longer, more networks are trusted, or privileged access needs fewer checks |
| `AO-ENTRA-004` | high | A conditional access policy blocks every user and application without excluding anyone |
| `AO-ENTRA-005` | high | An application, service principal or group is deleted, replaced or disabled; medium for users, credentials and sign-in settings |
| `AO-ENTRA-006` | medium | Access is granted, changed or removed: roles, permissions, licenses, members, owners or credentials |
| `AO-ENTRA-007` | medium | An application, group or access package opens to more people, or accepts a weaker way of signing in |

The first four also apply to new resources. A role granted on request counts the same as a
permanent one. Report-only policies are not enforced, so weakening one is not reported.

Of the 58 types of azuread 3.10.0, 54 have a role in these rules and the others use the general
rules. The lists are in [`entra.py`](../src/andesops/rules/entra.py).

Known gaps: `azuread_directory_role_member` points to the role inside your tenant, so the plan
does not say which one it is; custom roles are checked only for the right to add credentials;
the plan does not say who belongs to a group that is excluded; and a policy that is deleted is
reported even if it was disabled.

## More about the settings

### Dangerous ports

| Use | Ports |
| --- | --- |
| Administration | SSH 22, Telnet 23, RDP 3389, VNC 5900, WinRM 5985 and 5986 |
| Databases | SQL Server 1433, Oracle 1521, MySQL 3306, PostgreSQL 5432, Redis 6379 and 6380, Cassandra 9042, Elasticsearch 9200, Memcached 11211, MongoDB 27017 |
| Files and containers | SMB 445, NFS 2049, Docker 2375 and 2376, etcd 2379, Kubelet 10250 |

Web ports are not in the list, because they are often public on purpose. A service that listens
on another port is not recognized. In a NAT rule, both the public and the internal port count.

### Retention and sizes

Retention follows the meaning of each service: where zero means forever, moving from 90 to 0
is not reported. Leaving a single zone is not a loss of redundancy.

Sizes are compared by the processors in their name, such as 4 in `Standard_D4s_v5`, and by the
order of the tiers of each service. A newer series with the same processors is not a reduction.
Moving from a general series to a burstable one is, because it cannot use its processors all
the time. Two sizes without a clear order, such as the DTU and vCore models of a database, are
reported as undetermined.

The [access settings](../src/andesops/rules/azure/settings.py), the
[protection settings](../src/andesops/rules/azure/protection.py), the
[capacity settings](../src/andesops/rules/azure/capacity.py) and the
[types](../src/andesops/rules/azure/resource_types.py)
are explicit lists, checked against the azurerm 5.16.0 schema. Known gaps: IP groups and the
priority of the rules in Azure Firewall; addresses in App
Service restrictions, IoT DPS filters, Oracle databases and Batch node management; default
actions of App Service deployment sites; the speed of processors and disks; capacity that a module or a pipeline sets outside
Terraform; SQL Server and SAP HANA
policies in virtual machines; and individual rules disabled inside a web application firewall.

## Output and gate

`--format text` prints a summary for people and implies `--risk`; JSON remains the
default. Resource names appear only with `--include-addresses`.

`--fail-on high` or `--fail-on medium` returns exit code 2 when any change needs at
least that attention. It implies `--risk` and can be combined with
`--fail-on-destructive` and with a [policy file](policy.md). Incomplete plans still return exit code 3.

| Field | Meaning |
| --- | --- |
| `overall_attention` | Highest attention among the changes, or `none` |
| `counts` | Number of changes per level |
| `changes` | Changes ordered by attention, then by number of dependents |
| `rule_id`, `reason` | The rule that decides the attention |
| `signals` | Every matching rule, with its reason and a recommendation or null |
| `action_reason` | Why Terraform deletes or replaces the resource, or null |
| `replacement_attributes` | Names, never values, of the root attributes that force replacement |
| `direct_dependents`, `total_dependents` | Observed remaining dependents, null if undetermined |
| `dependents_are_lower_bound` | A processing budget may have hidden more dependents |
