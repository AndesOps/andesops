"""The guide of rules, for `andesops explain`. A test keeps it equal to docs/rules.md."""

TEXT = """# Rules

Why each rule matters and what to do when it appears. The exact conditions and limits are in
[review attention](risk-assessment.md).

A rule asks for a check; it does not say that the change is wrong. If the change is intended and
the check is done, approve it. If the same warning is not useful for your team, use a
[policy exception](policy.md#exceptions) or [tell us](https://github.com/AndesOps/andesops/issues).

## General rules

They apply to every provider.

### AO-RISK-001

**Something in use disappears** · high

A resource is deleted or replaced while others depend on it. A replacement deletes it too, even
if Terraform creates it again a moment later: its dependents can lose service in between, and
what was stored inside is not copied.

**Check:** Review the resources that depend on it and plan for their interruption.

### AO-RISK-002

**Something disappears and its use is unknown** · high

A resource is deleted or replaced and the plan does not say what depends on it. AndesOps treats
it as if something did.

**Check:** Find out what uses it before applying; the plan does not say.

### AO-RISK-003

**Something disappears without observed use** · medium

No other resource of the plan depends on it. Something outside this configuration still could,
such as an application or another Terraform project.

**Check:** Confirm that nothing outside this configuration uses it.

### AO-RISK-004

**Terraform stops managing it** · medium

The resource keeps running, and costing, but no longer has code that describes it. Later
changes will not appear in any plan.

**Check:** Decide who manages it from now on; it will keep running.

### AO-RISK-005

**Something in use is updated** · medium

The resource stays, but others depend on it or its use is unknown. Some updates restart a
service or change what the others receive.

**Check:** Check whether the change interrupts the resources that depend on it.

### AO-RISK-006

**An update without observed use** · low

No other resource of the plan depends on it.

### AO-RISK-007

**Only tags or descriptions change** · low

They do not change how a resource works, although cost reports or Azure policies can use tags.

### AO-RISK-008

**A new resource** · low

Nothing depends on it yet. Other rules still apply if it opens access or changes the traffic of
something in use.

### AO-RISK-009

**It affects something critical** · medium or high

The team marked the resource, or something that needs it, as
[critical](policy.md#critical-resources) in its policy.

**Check:** Agree the change with its owner, and prepare how to go back.

## Azure: what a resource is for

They depend on the [role of the resource type](azure-coverage.md).

### AO-AZURE-001

**Data can be lost** · high

A type that can hold data is deleted or replaced, such as a database, a storage account or a
disk. The new one starts empty.

**Check:** Verify a recent backup and that it can be restored before applying.

### AO-AZURE-002

**Traffic loses a control or a service** · high

A security rule, route, DNS record or similar is removed while what it controls remains, or a
service that carries traffic is deleted or replaced. Traffic can stop, or start to pass without
a filter.

**Check:** Confirm what will filter, route or resolve this traffic afterwards.

### AO-AZURE-003

**The path of traffic changes** · medium

A network or DNS rule is added to something that may be in use, or is updated. One wrong value
can stop a connection.

**Check:** Compare the rules before and after, and test the affected connections.

### AO-AZURE-004

**Someone loses access** · medium

A permission or a managed identity is deleted or replaced. A replaced identity is a new one,
and it does not keep the permissions of the old one.

**Check:** Confirm who loses access and that no workload still needs it.

### AO-AZURE-005

**Access changes** · medium

A permission is updated, or granted on something that may be in use.

**Check:** Confirm that the access is needed, with the smallest role and scope.

### AO-AZURE-006

**A lock against deletion disappears** · high

A management lock is deleted or replaced. While it is missing, what it protected can be deleted
by mistake.

**Check:** Confirm that the protected resources may now be deleted.

### AO-AZURE-118

**A protection of another resource disappears** · high

A backup, replica or other protection is deleted, or an alert, audit or policy assignment. The
resource keeps working, so the loss is noticed only when it is needed.

**Check:** Confirm that it is no longer needed, or what replaces it.

## Azure: who can reach it

They compare the setting before and after, and report only a change that weakens it.

### AO-AZURE-101

**A dangerous port opens to the internet** · high

Remote administration, a database or a file service becomes reachable from any address or a very
wide range. Automated attacks try these ports constantly. See the
[list of ports](risk-assessment.md#dangerous-ports). For administration, Azure Bastion or a VPN
avoid opening it.

**Check:** Allow only the addresses that need it, or use a private connection.

### AO-AZURE-121

**Azure Firewall stops filtering** · high

A rule allows any traffic between any addresses, so the others no longer matter. It is medium if
a rule lets any source reach any website, which makes it easier to take data out.

**Check:** Allow only the sources, destinations and ports that are needed.

### AO-AZURE-102

**Public network access is enabled** · high

A service that was closed accepts connections from public networks. Its credentials become the
only barrier, unless its firewall blocks by default.

**Check:** Confirm that it must be public; otherwise use a private endpoint.

### AO-AZURE-103

**Anonymous access is enabled** · high

Content can be read, or a service used, without signing in.

**Check:** Confirm that everyone on the internet may read or use it.

### AO-AZURE-104

**A firewall stops blocking by default** · high

The firewall of a service accepts networks that nobody listed.

**Check:** Confirm which networks must connect and allow only those.

### AO-AZURE-105

**A database opens to any address** · high

A firewall rule accepts the whole internet, or all of Azure, which includes the resources of
other customers.

**Check:** Allow only the addresses that need it, or use private access.

### AO-AZURE-106

**Access with keys or passwords is enabled** · medium

A shared key does not say who used it and does not expire by itself. An identity of Microsoft
Entra ID avoids both problems.

**Check:** Prefer Microsoft Entra ID identities, and rotate the keys if they are used.

### AO-AZURE-110

**A very broad role is granted** · high

Owner, or a role that can give access to others, lets its holder obtain any permission in that
scope. Contributor can change or delete everything in it.

**Check:** Use a role with only the needed actions, on the smallest scope.

### AO-AZURE-111

**A weak way to publish or debug is enabled** · medium

Remote debugging, publishing with a password or FTP without encryption gives another way into
an application.

**Check:** Turn it off again after its use, or publish with an identity.

## Azure: how it is protected

They also compare before and after.

### AO-AZURE-107

**Old TLS versions are accepted** · medium

TLS 1.0 and 1.1 have known weaknesses and many standards no longer allow them.

**Check:** Require TLS 1.2 or later unless an old client still needs less.

### AO-AZURE-108

**Connections without encryption are accepted** · medium

Someone on the path could read or change the data, including credentials.

**Check:** Require encrypted connections and update the clients that do not use them.

### AO-AZURE-113

**A layer of encryption is turned off** · medium

Azure encrypts stored data by default. This is an additional layer that somebody asked for, or a
key of your own that lets you decide who can read the data. Changing one key for another is not
reported.

**Check:** Confirm that your encryption requirements are still met without it.

### AO-AZURE-114

**Backups, data or logs are kept for less time** · medium

What is older than the new period is lost, and it cannot be recovered by restoring the setting.

**Check:** Confirm that the shorter period meets your recovery and audit needs.

### AO-AZURE-115

**There are fewer copies** · medium

With fewer copies, zones, regions or replicas, a failure that went unnoticed before can now
interrupt the service.

**Check:** Confirm that it can tolerate the failure of a zone or region as you need.

### AO-AZURE-116

**Supervision is turned off** · medium

Without an alert, audit or log, a failure or an attack can go unnoticed, and there is less
evidence to investigate it.

**Check:** Confirm who will notice a failure, or turn it on again after the work.

### AO-AZURE-117

**A protection is reduced** · high

A firewall blocks less, stored data can be changed, an application stops asking to sign in, or
another defense is turned off.

**Check:** Confirm why the protection is reduced and what replaces it.

## Azure: what it can lose

### AO-AZURE-109

**A network loses addresses** · high

A virtual network or subnet loses address ranges, or subnets that were declared inside it. What
uses those addresses can lose its connection, or Azure can reject the change.

**Check:** Confirm that nothing uses those addresses, including peered networks.

### AO-AZURE-112

**A resource loses its identity** · medium

An application that uses that identity to read secrets or data stops being able to do it, even
though its code did not change.

**Check:** Confirm which permissions that identity has and what uses it.

### AO-AZURE-119

**A resource has less capacity** · medium

A smaller size, fewer instances or a lower limit saves money, but the service can become slow or
reject requests at the busiest time. A low average hides those moments.

**Check:** Compare it with the highest use of the last weeks, not with the average.

### AO-AZURE-120

**A resource restarts to change its size** · medium

Azure restarts a virtual machine or a database server to give it another size, even a larger one.
Its connections are cut while it restarts.

**Check:** Choose a moment when a short interruption is acceptable.

### AO-AZURE-122

**Something outside this plan changes** · medium

A resource of `azapi` changes a setting, or runs an action, on something that already exists. The
plan shows the request but not how things are now, so nobody can compare them.

**Check:** Read the current values in Azure, and prepare how to go back.

### AO-AZURE-123

**Azure shows that something still uses it** · high

A resource is deleted or replaced, and the plan does not show that others use it: a virtual machine
that keeps its diagnostics in a storage account, a web app with a role on a database, or a private
endpoint of another team. They can stop working, or Azure refuses the deletion halfway. It appears
only with an [inventory of Azure](azure-inventory.md).

**Check:** Agree the change with the owners of those resources before applying.

### AO-AZURE-124

**It contains something that the plan does not show** · high

A resource group, a server or another container is deleted or replaced, and Azure shows resources
inside it that this plan does not mention. They disappear too, with their data. It appears only with an
[inventory of Azure](azure-inventory.md).

**Check:** Confirm that nobody needs what is inside, or move it out first.

## Microsoft Entra ID: who can sign in

### AO-ENTRA-001

**An administrator role is granted** · high

Whoever has it, or whoever enters with that account, can change who has access to everything. It
is medium for roles with less reach.

**Check:** Use a role with less power, or make it available only on request.

### AO-ENTRA-002

**An application receives a very broad permission** · high

An application has no second factor and nobody watches it. If its secret leaks, the permission
goes with it.

**Check:** Grant a permission with less reach, and confirm who owns the application.

### AO-ENTRA-003

**Signing in is less protected** · high

A policy that asked for a second factor, or that blocked some places, does it less or no longer.
Stolen passwords become more useful.

**Check:** Confirm who will sign in with less protection, and for how long.

### AO-ENTRA-004

**A policy can lock everyone out** · high

It blocks all the users in all the applications, and that includes the administrators who would
have to correct it.

**Check:** Leave out an emergency account, and try it first in report-only mode.

### AO-ENTRA-005

**Something stops being able to sign in** · high

An application, a group or a credential disappears or is disabled. A new one with the same name
is not the same: it has another identifier, and it does not recover the access.

**Check:** Confirm who signs in with it, and whether a replacement is ready.

### AO-ENTRA-006

**Access changes** · medium

A person, a group or an application gains or loses access to something that already exists.

**Check:** Confirm with the owner who gains or loses access.

### AO-ENTRA-007

**An application or a group opens more** · medium

More people or organizations can use it, it accepts a weaker way of signing in, or it can send
its codes to an address that is not safe.

**Check:** Confirm that the wider or weaker access is intended.
"""
