"""Who uses a network according to Azure, although it is not in the plan."""

from collections import Counter
from dataclasses import dataclass

from andesops.inventory.reader import NETWORK, Inventory
from andesops.rules.azure import azapi
from andesops.rules.evidence import Signal
from andesops.terraform.plan import DESTRUCTIVE, Change, Plan, kind_of

TARGETS = frozenset({"azurerm_virtual_network", "azurerm_subnet"})
VIRTUAL_NETWORK = "microsoft.network/virtualnetworks"
LABELS = {
    "microsoft.network/privateendpoints": "private endpoint",
    "microsoft.network/networkinterfaces": "network interface",
    VIRTUAL_NETWORK: "peered network",
    "microsoft.network/privatednszones/virtualnetworklinks": "private DNS link",
}
OTHER = "other resource"
ORDER = (*LABELS.values(), OTHER)
# They are attached to a network to configure or watch it; they lose nothing without it.
ATTACHED = frozenset({
    "microsoft.network/networksecuritygroups", "microsoft.network/routetables",
    "microsoft.network/natgateways", "microsoft.network/ddosprotectionplans",
    "microsoft.network/networkintentpolicies", "microsoft.network/serviceendpointpolicies",
    "microsoft.network/networkwatchers/flowlogs",
})


@dataclass(frozen=True, slots=True, order=True)
class User:
    label: str
    # The resource group and the name, such as payments/orders.
    name: str


@dataclass(frozen=True, slots=True)
class Outside:
    # What uses each deleted or replaced network, by the index of its change.
    users: dict[int, tuple[User, ...]]
    # Networks that the inventory does not have, so nobody knows who uses them.
    missing: tuple[int, ...]

    def signal(self, change: Change) -> Signal | None:
        users = self.users.get(change.index)
        if not users:
            return None
        counts = Counter(user.label for user in users)
        parts = [f"{counts[label]} {label}{'' if counts[label] == 1 else 's'}"
                 for label in ORDER if counts[label]]
        listed = " and ".join([", ".join(parts[:-1]), parts[-1]] if len(parts) > 1 else parts)
        action = "deleted" if change.operation == "delete" else "replaced"
        total = (f"{len(users)} resource{'' if len(users) == 1 else 's'} outside this plan "
                 f"use{'s' if len(users) == 1 else ''} it")
        return Signal("high", "AO-AZURE-123", f"Will be {action}, and {total}: {listed}.",
                      source="azure")


def _name(identifier: str) -> str:
    parts = identifier.split("/")
    # A name inside another one keeps both, such as the link of a DNS zone.
    return "/".join([parts[4], *parts[8::2]])


def _inside(link: str, target: str) -> bool:
    return link == target or link.startswith(f"{target}/")


def find_outside(plan: Plan, inventory: Inventory) -> Outside:
    """Compare the networks that the plan deletes or replaces with what exists in Azure."""
    # These two act on a resource that Terraform does not manage here.
    managed = {change.cloud_id for change in plan.changes if change.cloud_id
               and change.mode == "managed"
               and kind_of(change) not in (azapi.UPDATE, azapi.ACTION)}
    # The users of each network: its own record also says which networks it is peered with.
    links: dict[str, list[tuple[str, str, str]]] = {}
    known = set()
    for resource in inventory.resources:
        identifier = resource.id.lower()
        if resource.kind == VIRTUAL_NETWORK:
            known.add(identifier)
        if resource.kind in ATTACHED:
            continue
        for link in resource.links:
            found = NETWORK.match(link)
            if found is None or found[0] == identifier:
                continue
            links.setdefault(found[0], []).append((link, resource.id, resource.kind))
            if resource.kind == VIRTUAL_NETWORK:
                links.setdefault(identifier, []).append((identifier, found[0], VIRTUAL_NETWORK))
    users: dict[int, tuple[User, ...]] = {}
    missing = []
    for change in plan.changes:
        if (change.mode != "managed" or change.operation not in DESTRUCTIVE
                or kind_of(change) not in TARGETS):
            continue
        target = change.cloud_id or ""
        network = NETWORK.match(target)
        if network is None or network[0] not in known:
            missing.append(change.index)
            continue
        # A resource can use several subnets, and a peering is written in both networks.
        found_users = {identifier.lower(): User(LABELS.get(kind, OTHER), _name(identifier))
                       for link, identifier, kind in reversed(links.get(network[0], []))
                       if _inside(link, target) and identifier.lower() not in managed}
        users[change.index] = tuple(sorted(
            found_users.values(), key=lambda user: (ORDER.index(user.label), user.name.lower())))
    return Outside(users, tuple(missing))
