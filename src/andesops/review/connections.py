"""What Azure shows about the resources that a plan deletes or replaces."""

from bisect import bisect_left
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Set
from dataclasses import dataclass, field

from andesops.inventory.reader import ROLE, CloudResource, Inventory
from andesops.inventory.relations import AUTOMATIC, NETWORK, label, needs
from andesops.review.impact import ImpactReport
from andesops.rules.azure import azapi
from andesops.rules.evidence import Signal
from andesops.terraform.plan import DESTRUCTIVE, Change, Plan, kind_of

# Resources of Terraform whose identifier is the one of the resource that they configure.
SETTINGS = ("_association", "_attachment", "_customer_managed_key", "_network_rules",
            "_network_rule_set", "_network_acl", "_static_website", "_queue_properties",
            "_table_properties", "_active_slot", "_dns_servers")
MAX_LISTED = 200


@dataclass(frozen=True, slots=True)
class Connected:
    label: str
    # The resource group and the name, such as payments/orders.
    name: str
    # How it is known: "reference", "address", "role", "inside", or where a role from above
    # applies: "container", "group" or "subscription".
    evidence: str


@dataclass(frozen=True, slots=True)
class Connections:
    """What is connected to one resource, by what would happen to it."""

    users: tuple[Connected, ...] = ()
    inside: tuple[Connected, ...] = ()
    # What the resource itself uses, which stays without it.
    uses: tuple[Connected, ...] = ()
    # Identities with a role on what contains it. They could use it, or never touch it.
    reach: tuple[Connected, ...] = ()


@dataclass(frozen=True, slots=True)
class CloudReview:
    found: dict[int, Connections]
    # Resources that the inventory does not have, so nobody knows who uses them.
    missing: tuple[int, ...]

    def signals(self, change: Change) -> Iterator[Signal]:
        found = self.found.get(change.index)
        if found is None:
            return
        action = "deleted" if change.operation == "delete" else "replaced"
        if found.users:
            verb = "uses" if len(found.users) == 1 else "use"
            yield Signal(
                "high", "AO-AZURE-123",
                f"Will be {action}, and the plan does not show that {_count(found.users)} {verb} "
                f"it: {counted(found.users)}.", source="azure")
        if found.inside:
            yield Signal(
                "high", "AO-AZURE-124",
                f"Will be {action} with {_count(found.inside)} inside it that the plan does not "
                f"show: {counted(found.inside)}.", source="azure")


def _count(items: tuple[Connected, ...]) -> str:
    return f"{len(items)} resource{'' if len(items) == 1 else 's'}"


def _plural(text: str) -> str:
    if text.endswith(("s", "x")):
        return f"{text}es"
    consonant = text.endswith("y") and text[-2] not in "aeiou"
    return f"{text[:-1]}ies" if consonant else f"{text}s"


def counted(items: Iterable[Connected]) -> str:
    """Such as `2 virtual machines and 1 disk`, the most frequent first."""
    counts = sorted(Counter(item.label for item in items).items(),
                    key=lambda entry: (-entry[1], entry[0].lower()))
    parts = [f"{number} {name if number == 1 else _plural(name)}" for name, number in counts]
    return " and ".join([", ".join(parts[:-1]), parts[-1]] if len(parts) > 1 else parts)


def _name(identifier: str) -> str:
    parts = identifier.split("/")
    # A name inside another one keeps both, such as the link of a DNS zone.
    return "/".join([parts[4], *parts[8::2]]) if len(parts) > 8 else parts[-1]


def _kind(identifier: str) -> str:
    """The type in an identifier; the last provider counts, such as a role on a network."""
    parts = identifier.rpartition("/providers/")[2].split("/")
    return "/".join([parts[0], *parts[1::2]])


def _within(identifier: str, container: str) -> bool:
    return identifier == container or identifier.startswith(f"{container}/")


def _ancestors(identifier: str) -> Iterator[str]:
    while identifier := identifier.rpartition("/")[0]:
        yield identifier


@dataclass(slots=True)
class _Index:
    """Sorted pairs, to find quickly everything at or below an identifier."""

    pairs: list[tuple[str, int]] = field(default_factory=list)

    def within(self, container: str) -> Iterator[tuple[str, int]]:
        # "0" comes right after "/", so the second range has everything below the container.
        for start, end in ((container, f"{container}\0"), (f"{container}/", f"{container}0")):
            low = bisect_left(self.pairs, start, key=lambda pair: pair[0])
            high = bisect_left(self.pairs, end, key=lambda pair: pair[0])
            yield from self.pairs[low:high]


class _Cloud:
    def __init__(self, inventory: Inventory) -> None:
        # The role assignments are connections between the others, not resources.
        self.resources = [item for item in inventory.resources if item.kind != ROLE]
        self.ids = [item.id.lower() for item in self.resources]
        self.index = {name: index for index, name in enumerate(self.ids)}
        self.places = _Index(sorted((name, index) for index, name in enumerate(self.ids)))
        self.links = _Index(sorted(
            (link, index) for index, item in enumerate(self.resources) for link in item.links))
        self.subscriptions = {name.split("/")[2] for name in self.ids if name.count("/") > 2}
        self.hosts: dict[str, list[int]] = defaultdict(list)
        identities: dict[str, list[int]] = defaultdict(list)
        for index, item in enumerate(self.resources):
            for host in item.hosts:
                self.hosts[host].append(index)
            for principal in item.principals:
                identities[principal].append(index)
        # Who receives a role, and where. The other way around too.
        self.roles = _Index(sorted({
            (item.scope, index) for item in inventory.resources
            if item.kind == ROLE and item.scope
            for principal in item.principals for index in identities[principal]}))
        self.scopes: dict[int, list[str]] = defaultdict(list)
        for scope, index in self.roles.pairs:
            self.scopes[index].append(scope)

    def owned_hosts(self, index: int) -> Iterator[str]:
        """The addresses of the resource itself, which start with its name."""
        name = self.ids[index].rpartition("/")[2]
        for host in self.resources[index].hosts:
            first = host.partition(".")[0]
            if first == name or first.startswith(f"{name}-"):
                yield host

    def knows(self, target: str) -> bool:
        """Whether the inventory reaches the resource, or what contains it."""
        if next(self.places.within(target), None) is not None:
            return True
        if target.count("/") == 4:
            # Azure does not list resource groups; an empty one cannot be told apart.
            return target.split("/")[2] in self.subscriptions
        return any(name in self.index for name in _ancestors(target))

    def related(self, target: str) -> Iterator[tuple[int, str]]:
        """Resources that need the target or something inside it, and how it is known."""
        for link, index in self.links.within(target):
            if needs(self.resources[index].kind, _kind(link)):
                yield index, "reference"
        for name, owner in self.places.within(target):
            for host in self.owned_hosts(owner):
                for index in self.hosts[host]:
                    if needs(self.resources[index].kind, _kind(name)):
                        yield index, "address"
            # Both networks lose a peering, and the other one may not be readable.
            if self.resources[owner].kind == NETWORK:
                for link in self.resources[owner].links:
                    if _kind(link) == NETWORK and link in self.index:
                        yield self.index[link], "reference"
        for _, index in self.roles.within(target):
            yield index, "role"

    def from_above(self, target: str) -> Iterator[tuple[int, str]]:
        """Identities with a role on what contains the target, the closest role first."""
        for name in _ancestors(target):
            level = {2: "subscription", 4: "group"}.get(name.count("/"), "container")
            low = bisect_left(self.roles.pairs, name, key=lambda pair: pair[0])
            for scope, index in self.roles.pairs[low:]:
                if scope != name:
                    break
                yield index, level

    def hidden_peers(self, target: str) -> Iterator[str]:
        """Peered networks that the account cannot read."""
        for _, owner in self.places.within(target):
            if self.resources[owner].kind == NETWORK:
                for link in self.resources[owner].links:
                    if _kind(link) == NETWORK and link not in self.index:
                        yield link

    def used_by(self, target: str) -> Iterator[tuple[int, str]]:
        """What the target itself mentions, or has a role on."""
        for _, owner in self.places.within(target):
            item = self.resources[owner]
            for link in item.links:
                # The reference can be to a part, such as a subnet.
                whole = next((name for name in (link, *_ancestors(link)) if name in self.index),
                             None)
                if whole is not None:
                    yield self.index[whole], "reference"
            own = set(self.owned_hosts(owner))
            for host in item.hosts:
                for index in self.hosts[host] if host not in own else ():
                    if host in self.owned_hosts(index):
                        yield index, "address"
            for scope in self.scopes.get(owner, ()):
                if scope in self.index:
                    yield self.index[scope], "role"


def _deleted(plan: Plan) -> tuple[set[str], dict[str, set[int]]]:
    """Identifiers that disappear with the plan, and the changes of each one that it manages."""
    deleted: set[str] = set()
    managed: dict[str, set[int]] = defaultdict(set)
    for change in plan.changes:
        # The two types of azapi act on a resource that Terraform does not manage here.
        kind = kind_of(change)
        if (change.cloud_id is None or change.mode != "managed" or kind.endswith(SETTINGS)
                or kind in (azapi.UPDATE, azapi.ACTION)):
            continue
        managed[change.cloud_id].add(change.index)
        if change.operation == "delete":
            deleted.add(change.cloud_id)
    return deleted, managed


def _gone(identifier: str, deleted: Set[str], below: str = "") -> bool:
    """Whether the plan deletes it, or something that contains it and is below another one."""
    return any(name in deleted and len(name) > len(below)
               for name in (identifier, *_ancestors(identifier)))


def review_cloud(plan: Plan, impact: ImpactReport, inventory: Inventory) -> CloudReview:
    """Add what Azure knows to each resource that the plan deletes or replaces."""
    cloud = _Cloud(inventory)
    deleted, managed = _deleted(plan)
    operations = {change.index: change.operation for change in plan.changes}
    dependents = {seed.resource_index: {item.resource_index for item in seed.affected}
                  for seed in impact.seeds}
    gone = {index for index, name in enumerate(cloud.ids) if _gone(name, deleted)}
    cloud_ids = {change.index: change.cloud_id for change in plan.changes}

    def describe(pairs: Iterable[tuple[int, str]], skip: Set[int]) -> dict[int, Connected]:
        result: dict[int, Connected] = {}
        for index, evidence in pairs:
            if index not in result and index not in skip:
                result[index] = _connected(cloud.resources[index], evidence)
        return result

    found: dict[int, Connections] = {}
    missing = []
    for change in plan.changes:
        target = change.cloud_id
        if (target is None or change.operation not in DESTRUCTIVE
                or change.index not in managed.get(target, ())
                # A second resource of Terraform keeps the same thing in Azure.
                or any(operations[index] not in DESTRUCTIVE for index in managed[target])
                or "/resourcegroups/" not in target or _kind(target) == ROLE):
            continue
        if not cloud.knows(target):
            missing.append(change.index)
            continue
        own = {index for _, index in cloud.places.within(target)}
        # What contains it, what the plan deletes too, and what the plan already connects.
        names = {*_ancestors(target),
                 *(cloud_ids[index] for index in dependents.get(change.index, ()))}
        skip = own | gone | {index for name in names if name is not None
                             for _, index in cloud.places.within(name)
                             if cloud.ids[index] == name}
        users = describe(cloud.related(target), skip)
        others = {name: Connected(label(NETWORK), _name(name), "reference")
                  for name in cloud.hidden_peers(target)
                  if not _within(name, target) and not _gone(name, deleted)}
        inside = {index: _connected(cloud.resources[index], "inside") for index in own
                  if cloud.ids[index] != target and cloud.ids[index] not in managed
                  and not _gone(cloud.ids[index], deleted, target)
                  and cloud.resources[index].kind not in AUTOMATIC
                  and not cloud.ids[index].endswith("/databases/master")}
        uses = describe(cloud.used_by(target), skip | users.keys())
        reach = describe(cloud.from_above(target), skip | users.keys())
        found[change.index] = Connections(
            _ordered([*users.values(), *others.values()]), _ordered(inside.values()),
            _ordered(uses.values()), _ordered(reach.values()))
    return CloudReview(found, tuple(missing))


def _connected(item: CloudResource, evidence: str) -> Connected:
    return Connected(label(item.kind), _name(item.id), evidence)


def _ordered(items: Iterable[Connected]) -> tuple[Connected, ...]:
    """One entry for each resource: a private endpoint also has its network interface."""
    unique = {(item.label, item.name.lower()): item for item in items}
    return tuple(unique[key] for key in sorted(unique, key=lambda key: (key[0].lower(), key[1])))
