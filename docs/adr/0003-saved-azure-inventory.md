# ADR 0003 — A saved inventory of Azure

Status: proposed for review.

## Context
A plan only knows the resources of its own project. Who else uses what it deletes is the most useful
thing that it cannot say, and Azure Resource Graph knows a large part of it.

## Decision
Keep the analysis offline and read a saved answer, as with the plan. One separate command,
`andesops inventory --save`, starts the Azure CLI of the user, only when asked; a large account
needs many pages, and asking for them by hand invites mistakes. The same command can write the
request without sending it. `scan` never starts a program or uses the network.

Use three kinds of evidence, each with its name in the report: a reference, an address of Azure and a
role of an identity. The query returns nothing else. Azure records some relations in both directions,
so a curated table says who needs whom; a type that is not in it counts as a user, because missing
knowledge must not hide a warning. An answer with missing pages is rejected.

## Consequences
AndesOps needs no credentials or new dependencies, and the same plan, policy and inventory always
give the same review. It works for every type without one rule for each. The table needs
maintenance, and a missing entry can report a user that is not one. The picture can be old, and what
the account cannot read stays unknown.

## Non-goals
No permanent connection, no copy of the settings of a resource, and no claim about connections
that Azure does not record, such as a password inside an application.
