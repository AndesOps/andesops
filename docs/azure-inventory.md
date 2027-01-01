# What Azure knows and the plan does not

A Terraform plan shows only what its own project manages. If a virtual machine of another team
keeps its diagnostics in your storage account, the plan says nothing about it. With an inventory of
Azure, the review does:

```text
  - azurerm_mssql_server.main: delete
    Seen in Azure: Will be deleted, and the plan does not show that 2 resources use it: 1 private endpoint and 1 virtual machine. [AO-AZURE-123]
    Seen in Azure: Will be deleted with 1 resource inside it that the plan does not show: 1 SQL database. [AO-AZURE-124]
    Used by: private endpoint shop/pe-sql, virtual machine shop/vm-shop (by a role)
    Contains: SQL database data/sql-shop/orders-db
```

It is optional, and it works for every type of Azure resource that the plan deletes or replaces, from
`azurerm` or `azapi`.

## Save the inventory

You need the [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli), signed in with
`az login`. The commands are the same in Linux, macOS and Windows:

```bash
andesops inventory --save azure.json
andesops scan --plan plan.json --inventory azure.json --format text --include-addresses
```

The first command starts your Azure CLI, which only reads and saves every page of the answer.
AndesOps never sees your password or your token. The second one works offline, as always, and you can
use the same inventory with several plans.

### Permissions

The role **Reader** is enough. The inventory has only the subscriptions that the account can read, so
use one that can read everything connected to what you change.

### Without starting the Azure CLI

To send the request yourself, or to read it first:

```bash
andesops inventory > request.json
az rest --method post --url "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01" --body "@request.json" --output-file azure.json
```

Azure answers up to 1000 resources at a time. Ask for the next ones with
`andesops inventory --skip 1000`, and use `--inventory` once for each file. If some are missing,
AndesOps ends with code 3, because a partial answer could hide who uses a resource.

## How a connection is known

| In the review | Evidence | Example |
| --- | --- | --- |
| Nothing else | One mentions the identifier of the other | A web app and its App Service plan, a machine and its disk |
| `(by its address)` | One has the address of the other in its settings of Azure | The diagnostics of a machine in `account.blob.core.windows.net` |
| `(by a role)` | The identity of one has a role on the other | A machine that reads a database with its managed identity |

The review separates four things:

| Line | Meaning | Attention |
| --- | --- | --- |
| **Used by** | They need what disappears | [`AO-AZURE-123`](rules.md#ao-azure-123), high |
| **Contains** | They disappear with it | [`AO-AZURE-124`](rules.md#ao-azure-124), high |
| **Also connected to** | What it used stays without it, such as the disk of a deleted machine | Only information |
| **Could also use it** | Their identity has a role on its resource group, its subscription or what contains it | Only information |

A role on a whole resource group gives access to everything inside, but does not say what is really
used. So it never changes the attention, and it helps to know whom to ask.

What the plan already connects, or deletes too, is not repeated. When an inventory is used, each reason
says if it was **seen in the plan** or **seen in Azure**.

Azure writes some relations in both directions. AndesOps has a table to know who needs whom: a
machine needs its network interface, not the other way around. Alerts that only watch a resource do not
count, and a type without an entry in the table counts as a user, so that it is not hidden.

## What Azure does not know

**Without one of those three connections, AndesOps cannot see it.** For example:

- A connection string, a password or an address kept inside a machine, a file or the settings of an
  application. A machine that signs in to a database with a user and password looks unrelated.
- Two resources that only share a network.
- Applications outside Azure, and people with access.

Use managed identities and private endpoints: they are safer, and they also make the connection
visible.

Other limits:

- It is a picture of one moment. Save it again before an important review.
- A resource that the account cannot read is not there. If what you delete is not in the inventory,
  the review says that its use is unknown.
- Roles of a management group are not followed, and the review does not say which role it is: it can be
  one that does not reach that type of resource.
- Backups, and parts that are not separate resources, such as a secret or a blob container, are not
  listed.
- A new resource can take some minutes to appear.

## Privacy

The request asks for identifiers, types, addresses of Azure services and the identities and roles that
connect them. It does not ask for any other setting. The file contains names of your infrastructure, so
treat it like `plan.json`: do not commit or publish it.

The review hides the names unless you use `--include-addresses`, and never shows a subscription,
an identity or an address.
