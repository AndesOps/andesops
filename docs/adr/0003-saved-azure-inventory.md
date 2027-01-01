# ADR 0003 — A saved inventory of Azure

Status: proposed for review.

## Context
A plan only knows the resources of its own project. What another team connected to a network is the
most useful thing that it cannot say, and Azure Resource Graph knows it.

## Decision
Keep the core offline. AndesOps writes the request and reads the saved answer, as it does with
the plan; the user sends the request with the Azure CLI. The query returns identifiers only. An
answer with missing pages is rejected. Each reason states its source, the plan or Azure. Start with
deleted and replaced networks, where the cost of not knowing is highest.

## Consequences
AndesOps needs no credentials, permissions or new dependencies, and the same plan, policy and
inventory always give the same review. The user runs one more command, and the picture can be
old. Resources that the account cannot read stay unknown, and the review says so.

## Non-goals
No connection to Azure from AndesOps, no permanent copy of the inventory, and no claim about which
applications use a network.
