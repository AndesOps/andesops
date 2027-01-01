"""Deterministic review priority from plan evidence, never an outage probability."""

from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Set
from dataclasses import dataclass

from andesops.review.connections import CloudReview
from andesops.review.impact import ImpactReport, SeedImpact
from andesops.review.reach import Reach
from andesops.rules import entra
from andesops.rules.azure import azapi, resource_types
from andesops.rules.evidence import Signal
from andesops.terraform.plan import DESTRUCTIVE, Change, Plan, kind_of

LEVELS = ("high", "medium", "low")
CREATE_AND_FORGET = frozenset({"create-then-forget", "forget-then-create"})
FORGET = CREATE_AND_FORGET | {"forget"}
NEW = CREATE_AND_FORGET | {"create"}

# What a person should check before approving. None of it was checked by AndesOps.
RECOMMENDATIONS = {
    "AO-RISK-001": "Review the resources that depend on it and plan for their interruption.",
    "AO-RISK-002": "Find out what uses it before applying; the plan does not say.",
    "AO-RISK-003": "Confirm that nothing outside this configuration uses it.",
    "AO-RISK-004": "Decide who manages it from now on; it will keep running.",
    "AO-RISK-005": "Check whether the change interrupts the resources that depend on it.",
    "AO-RISK-009": "Agree the change with its owner, and prepare how to go back.",
    "AO-AZURE-001": "Verify a recent backup and that it can be restored before applying.",
    "AO-AZURE-002": "Confirm what will filter, route or resolve this traffic afterwards.",
    "AO-AZURE-003": "Compare the rules before and after, and test the affected connections.",
    "AO-AZURE-004": "Confirm who loses access and that no workload still needs it.",
    "AO-AZURE-005": "Confirm that the access is needed, with the smallest role and scope.",
    "AO-AZURE-006": "Confirm that the protected resources may now be deleted.",
    "AO-AZURE-101": "Allow only the addresses that need it, or use a private connection.",
    "AO-AZURE-102": "Confirm that it must be public; otherwise use a private endpoint.",
    "AO-AZURE-103": "Confirm that everyone on the internet may read or use it.",
    "AO-AZURE-104": "Confirm which networks must connect and allow only those.",
    "AO-AZURE-105": "Allow only the addresses that need it, or use private access.",
    "AO-AZURE-106": "Prefer Microsoft Entra ID identities, and rotate the keys if they are used.",
    "AO-AZURE-107": "Require TLS 1.2 or later unless an old client still needs less.",
    "AO-AZURE-108": "Require encrypted connections and update the clients that do not use them.",
    "AO-AZURE-109": "Confirm that nothing uses those addresses, including peered networks.",
    "AO-AZURE-110": "Use a role with only the needed actions, on the smallest scope.",
    "AO-AZURE-111": "Turn it off again after its use, or publish with an identity.",
    "AO-AZURE-112": "Confirm which permissions that identity has and what uses it.",
    "AO-AZURE-113": "Confirm that your encryption requirements are still met without it.",
    "AO-AZURE-114": "Confirm that the shorter period meets your recovery and audit needs.",
    "AO-AZURE-115": "Confirm that it can tolerate the failure of a zone or region as you need.",
    "AO-AZURE-116": "Confirm who will notice a failure, or turn it on again after the work.",
    "AO-AZURE-117": "Confirm why the protection is reduced and what replaces it.",
    "AO-AZURE-118": "Confirm that it is no longer needed, or what replaces it.",
    "AO-AZURE-119": "Compare it with the highest use of the last weeks, not with the average.",
    "AO-AZURE-120": "Choose a moment when a short interruption is acceptable.",
    "AO-AZURE-121": "Allow only the sources, destinations and ports that are needed.",
    "AO-AZURE-122": "Read the current values in Azure, and prepare how to go back.",
    "AO-AZURE-123": "Agree the change with the owners of those resources before applying.",
    "AO-AZURE-124": "Confirm that nobody needs what is inside, or move it out first.",
    "AO-ENTRA-001": "Use a role with less power, or make it available only on request.",
    "AO-ENTRA-002": "Grant a permission with less reach, and confirm who owns the application.",
    "AO-ENTRA-003": "Confirm who will sign in with less protection, and for how long.",
    "AO-ENTRA-004": "Leave out an emergency account, and try it first in report-only mode.",
    "AO-ENTRA-005": "Confirm who signs in with it, and whether a replacement is ready.",
    "AO-ENTRA-006": "Confirm with the owner who gains or loses access.",
    "AO-ENTRA-007": "Confirm that the wider or weaker access is intended.",
}


@dataclass(frozen=True, slots=True)
class Assessment:
    resource_index: int
    operation: str
    # Never empty; the first signal has the highest attention.
    signals: tuple[Signal, ...]
    # None when the evidence cannot establish the dependents.
    direct_dependents: int | None
    total_dependents: int | None
    lower_bound: bool

    @property
    def attention(self) -> str:
        return self.signals[0].attention


@dataclass(frozen=True, slots=True)
class RiskReport:
    overall: str
    counts: dict[str, int]
    assessments: tuple[Assessment, ...]


@dataclass(frozen=True, slots=True)
class _Dependents:
    direct: int
    total: int
    truncated: bool
    # Dependents that the same plan deletes; they are not counted above.
    deleted: int


def _dependents(seed: SeedImpact | None, changes: dict[int, Change]) -> _Dependents | None:
    """Count managed dependents that will still exist, or None if undetermined."""
    if seed is None or not seed.mapped:
        return None
    managed = [item for item in seed.affected if changes[item.resource_index].mode == "managed"]
    remaining = [
        item for item in managed if changes[item.resource_index].operation != "delete"]
    truncated = seed.budget_limited or seed.depth_limited
    if not remaining and truncated:
        return None
    return _Dependents(
        sum(item.distance == 1 for item in remaining), len(remaining), truncated,
        len(managed) - len(remaining))


def _general(change: Change, dependents: _Dependents | None) -> Signal:
    """Rules for any provider: what happens and who depends on it."""
    known = None
    if dependents and dependents.total:
        count = dependents.total
        known = (f"{'at least ' if dependents.truncated else ''}{count} "
                 f"resource{'' if count == 1 else 's'} depend{'s' if count == 1 else ''} on it")
    # Azure keeps what azapi changed in a resource that it does not manage.
    left_in_azure = change.operation == "delete" and kind_of(change) in (azapi.UPDATE, azapi.ACTION)
    if change.operation in DESTRUCTIVE and not left_in_azure:
        action = "deleted" if change.operation == "delete" else "replaced"
        if known:
            return Signal("high", "AO-RISK-001", f"Will be {action} and {known}.")
        if dependents is None:
            return Signal("high", "AO-RISK-002",
                          f"Will be {action} and its dependents cannot be determined.")
        none = ("everything that depends on it is also deleted" if dependents.deleted
                else "no dependents were observed")
        return Signal("medium", "AO-RISK-003", f"Will be {action}; {none}.")
    if left_in_azure or change.operation in FORGET:
        return Signal("medium", "AO-RISK-004",
                      "Will leave Terraform management without being deleted.")
    if change.operation == "create":
        return Signal("low", "AO-RISK-008", "New resource.")
    if change.tags_only:
        return Signal("low", "AO-RISK-007", "Only tags or descriptions change.")
    if known:
        return Signal("medium", "AO-RISK-005", f"Will be updated and {known}.")
    if dependents is None:
        return Signal("medium", "AO-RISK-005",
                      "Will be updated and its dependents cannot be determined.")
    return Signal("low", "AO-RISK-006", "Will be updated; no dependents were observed.")


def _azure(change: Change, targets: list[Change]) -> Iterator[Signal]:
    """Rules for known Azure types; targets are the resources that this one acts on."""
    kind = kind_of(change)
    if not kind.startswith(("azurerm_", "azuread_")) or change.tags_only:
        return
    destructive = change.operation in DESTRUCTIVE
    action = "deleted" if change.operation == "delete" else "replaced"
    # Removing a rule together with its target, or adding both, changes nothing else.
    # Without an observed target, assume that it already exists and remains.
    target_deleted = bool(targets) and all(item.operation == "delete" for item in targets)
    target_new = bool(targets) and all(item.operation == "create" for item in targets)

    if kind.startswith("azuread_"):
        if change.operation in DESTRUCTIVE | {"create", "update"}:
            yield from entra.of_type(kind, change.operation, target_deleted=target_deleted,
                                     target_new=target_new)
        return
    if kind in resource_types.PERSISTENT_DATA and destructive:
        yield Signal("high", "AO-AZURE-001", f"Can hold persistent data and will be {action}.")
    if kind in resource_types.TRAFFIC_CONTROL:
        if change.operation == "delete" and not target_deleted:
            yield Signal("high", "AO-AZURE-002",
                         "Controls network traffic or name resolution and will be deleted.")
        elif change.operation == "create" and not target_new:
            yield Signal("medium", "AO-AZURE-003",
                         "Adds a network or name resolution rule to something that may be in use.")
    if kind in resource_types.TRAFFIC_SERVICES and destructive and not target_deleted:
        yield Signal("high", "AO-AZURE-002",
                     "Carries or resolves network traffic and will be "
                     + ("deleted." if action == "deleted" else
                        "replaced, so its address or records can change."))
    if kind in resource_types.TRAFFIC_SETTINGS and change.operation == "update":
        yield Signal("medium", "AO-AZURE-003",
                     "Holds network or name resolution rules and will be updated.")
    if kind in resource_types.ACCESS:
        if destructive and not target_deleted:
            yield Signal("medium", "AO-AZURE-004", f"Grants access and will be {action}.")
        elif change.operation == "update" or (change.operation == "create" and not target_new):
            yield Signal("medium", "AO-AZURE-005", "Grants or changes access.")
    if kind in resource_types.IDENTITIES and destructive:
        yield Signal("medium", "AO-AZURE-004",
                     f"Other resources can use it to get access, and it will be {action}.")
    if change.operation == "delete" and not target_deleted:
        if kind in resource_types.PROTECTION:
            yield Signal("high", "AO-AZURE-118",
                         "Backs up, replicates or protects another resource and will be deleted.")
        elif kind in resource_types.OVERSIGHT:
            yield Signal("medium", "AO-AZURE-118",
                         "Monitors, audits or governs other resources and will be deleted.")
        elif kind in resource_types.ENCRYPTION_KEYS:
            yield Signal("medium", "AO-AZURE-113",
                         "Sets the encryption key of another resource and will be deleted.")
    if kind == resource_types.DELETION_LOCK and destructive and not target_deleted:
        yield Signal("high", "AO-AZURE-006", f"Protects against deletion and will be {action}.")


def _marked(count: int, verb: str) -> str:
    noun = "resource that is" if count == 1 else "resources that are"
    return verb.format(f"{count} {noun} marked as critical", "s" if count == 1 else "")


def _critical(
    change: Change, seed: SeedImpact | None, signals: list[Signal], critical: Set[int],
    changes: dict[int, Change], reach: Reach,
) -> Iterator[Signal]:
    """Raise the attention of what the team marked, and explain what reaches it.

    A new resource and a change of tags stay as they are. A plain update of a critical
    resource is medium; anything that another rule already found to be medium is high.
    """
    if not critical or change.tags_only:
        return
    new = change.operation in NEW
    attention = min((item.attention for item in signals), key=LEVELS.index)
    if change.index in critical and not new:
        plain = all(item.rule_id == "AO-RISK-005" for item in signals if item.attention != "low")
        yield Signal("medium" if plain else "high", "AO-RISK-009",
                     "Changes a resource that the policy marks as critical.")
    if attention == "low":
        return
    # What is deleted or still does not exist cannot be interrupted.
    marked = {index for index in critical if changes[index].operation not in (
        {"delete"} | (NEW if new else frozenset()))}
    dependents = marked & {item.resource_index for item in (seed.affected if seed else ())}
    if dependents and not new:
        yield Signal(attention, "AO-RISK-009",
                     _marked(len(dependents), "{0} depend{1} on it."))
    reached = reach.of(change.index)
    if reached is None:
        yield Signal(attention, "AO-RISK-009",
                     "It could act on critical resources; the plan is too large to check.")
    elif others := (marked & reached) - dependents:
        yield Signal(attention, "AO-RISK-009", _marked(len(others), "It acts on {0}."))


def assess(
    plan: Plan, impact: ImpactReport, critical: Set[int] = frozenset(),
    adjust: Callable[[Change, Signal], Signal] = lambda change, signal: signal,
    cloud: CloudReview | None = None,
) -> RiskReport:
    """Assess every managed change, including those beyond the impact budgets."""
    changes = {change.index: change for change in plan.changes}
    seeds = {seed.resource_index: seed for seed in impact.seeds}
    graph = plan.dependency_graph
    # A truncated graph can hide dependents of any resource.
    incomplete_graph = graph is None or graph.budget_exhausted
    targets: dict[int, list[Change]] = defaultdict(list)
    for edge in graph.edges if graph is not None and not incomplete_graph else ():
        target = changes[edge.dependency_index]
        kind = kind_of(target)
        if target.mode != "managed" or kind == resource_types.RESOURCE_GROUP:
            continue
        # A private endpoint acts on the service that it connects, not on its subnet.
        if (kind == "azurerm_subnet" and kind_of(changes[edge.dependent_index])
                == "azurerm_private_endpoint"):
            continue
        targets[edge.dependent_index].append(target)
    reach = Reach(plan)
    assessments = []
    for change in plan.changes:
        if change.mode != "managed" or change.operation in ("no-op", "read", "unsupported"):
            continue
        found = _dependents(seeds.get(change.index), changes)
        if found is not None and incomplete_graph:
            found = _Dependents(found.direct, found.total, True, 0) if found.total else None
        # A replacement says more than the restart that a new size needs.
        weakened = [item for item in change.weakened if not (
            item.rule_id == "AO-AZURE-120" and change.operation in DESTRUCTIVE)]
        signals = [adjust(change, signal) for signal in (
            _general(change, found), *(cloud.signals(change) if cloud else ()),
            *weakened,
            *_azure(change, targets[change.index]))]
        signals += list(_critical(
            change, seeds.get(change.index), signals, critical, changes, reach))
        # The sort is stable: at equal attention, a specific rule explains more.
        signals.sort(key=lambda item: (
            LEVELS.index(item.attention), item.rule_id.startswith("AO-RISK")))
        if len(signals) > 1:
            # What the team lowered stays in the review.
            signals = [item for item in signals if item.attention != "low" or item.adjusted_by]
        assessments.append(Assessment(
            change.index, change.operation, tuple(signals),
            found.direct if found else None,
            found.total if found else None,
            found.truncated if found else False,
        ))
    assessments.sort(key=lambda item: (
        LEVELS.index(item.attention), -(item.total_dependents or 0), item.resource_index))
    counts = Counter(item.attention for item in assessments)
    return RiskReport(
        overall=assessments[0].attention if assessments else "none",
        counts={level: counts[level] for level in LEVELS},
        assessments=tuple(assessments),
    )
