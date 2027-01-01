# What Azure knows and the plan does not

A Terraform plan shows only what its own project manages. If another team connected a private
endpoint to your network, the plan says nothing about it. With an inventory of Azure, the review
does:

```text
  - azurerm_subnet.data: delete
    Seen in Azure: Will be deleted, and 1 resource outside this plan uses it: 1 private endpoint. [AO-AZURE-123]
```

It is optional. Without it, the review is the same as before.

## Save the inventory

AndesOps does not connect to Azure and never asks for credentials. It writes a request, and you
send it with the [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli), after
`az login`. The commands are the same in Linux, macOS and Windows PowerShell:

```bash
andesops inventory > request.json
az rest --method post --url "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01" --body "@request.json" --output json > azure.json
andesops scan --plan plan.json --inventory azure.json --format text --include-addresses
```

The request only reads. An account with the role **Reader** is enough, and it sees only the
subscriptions that it can read. Use one that can read every subscription connected to your network.

### More than 1000 resources

Azure answers up to 1000 resources at a time. If there are more, AndesOps says how many are
missing and ends with code 3, because a partial answer could hide who uses a network. Save the
other pages and use all of them:

```bash
andesops inventory --skip 1000 > request-2.json
az rest --method post --url "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01" --body "@request-2.json" --output json > azure-2.json
andesops scan --plan plan.json --inventory azure.json --inventory azure-2.json --format text
```

## What is compared

Only the virtual networks and subnets that the plan deletes or replaces, from `azurerm` or `azapi`.
For each one, the rule [`AO-AZURE-123`](rules.md#ao-azure-123) lists what is connected to it and
this plan does not manage:

| In the review | What it is |
| --- | --- |
| private endpoint | A private connection to a service, such as a database |
| network interface | Usually a virtual machine |
| peered network | A virtual network connected by a peering, in any subscription |
| private DNS link | The network resolves the names of a private DNS zone |
| other resource | Anything else that mentions the network, such as a web app, a cluster, a gateway or a firewall rule of a storage account |

Security groups, route tables, NAT gateways and flow logs are left out: they configure or watch the
network, and lose nothing without it.

When an inventory is used, each reason says if it was **seen in the plan** or **seen in Azure**.

## Limits

- It is a picture of one moment. Save it again before each review, with the plan.
- It has only what the account can read. A resource in a subscription without access is not there.
- If a network is not in the inventory, the review says that its use there is unknown.
- It shows connections, not applications. Azure does not know that an application has an address
  of the network written in its settings.
- A resource created by another one can appear as outside the plan, such as the machines that a
  Kubernetes cluster of this same plan creates.

## Privacy

The request asks for the identifier and type of each resource, and for the networks that it mentions. It does
not ask for any other setting. Identifiers contain the names of your resources and the numbers of
your subscriptions, so treat `azure.json` like `plan.json`: do not commit or publish it.

The review hides the names unless you use `--include-addresses`, and never shows a subscription.
