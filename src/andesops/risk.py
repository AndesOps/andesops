"""Deterministic review priority from plan evidence, never an outage probability."""

from collections import Counter
from dataclasses import dataclass

from andesops.impact import ImpactReport, SeedImpact
from andesops.plan import Change, Plan

LEVELS = ("high", "medium", "low")
DESTRUCTIVE = frozenset({"delete", "replace-delete-first", "replace-create-first"})


@dataclass(frozen=True, slots=True)
class Assessment:
    resource_index: int
    operation: str
    attention: str
    rule_id: str
    reason: str
    # None when the evidence cannot establish the dependents.
    direct_dependents: int | None
    total_dependents: int | None
    lower_bound: bool


@dataclass(frozen=True, slots=True)
class RiskReport:
    overall: str
    counts: dict[str, int]
    assessments: tuple[Assessment, ...]


def _dependents(
    seed: SeedImpact | None, changes: dict[int, Change],
) -> tuple[int, int, bool] | None:
    """Count managed dependents that will still exist, or None if undetermined."""
    if seed is None or not seed.mapped:
        return None
    remaining = [
        item for item in seed.affected
        if changes[item.resource_index].mode == "managed"
        and changes[item.resource_index].operation != "delete"
    ]
    truncated = seed.budget_limited or seed.depth_limited
    if not remaining and truncated:
        return None
    return sum(item.distance == 1 for item in remaining), len(remaining), truncated


def _plural(count: int, truncated: bool) -> str:
    prefix = "at least " if truncated else ""
    verb = "depends" if count == 1 else "depend"
    return f"{prefix}{count} resource{'' if count == 1 else 's'} {verb} on it"


def _classify(
    change: Change, dependents: tuple[int, int, bool] | None,
) -> tuple[str, str, str]:
    known = _plural(dependents[1], dependents[2]) if dependents and dependents[1] else None
    if change.operation in DESTRUCTIVE:
        action = "deleted" if change.operation == "delete" else "replaced"
        if known:
            return "high", "AO-RISK-001", f"Will be {action} and {known}."
        if dependents is None:
            return "high", "AO-RISK-002", (
                f"Will be {action} and its dependents cannot be determined.")
        return "medium", "AO-RISK-003", f"Will be {action}; no dependents were observed."
    if change.operation in ("forget", "create-then-forget"):
        return "medium", "AO-RISK-004", "Will leave Terraform management without being deleted."
    if change.operation == "create":
        return "low", "AO-RISK-008", "New resource."
    if change.tags_only:
        return "low", "AO-RISK-007", "Only tags change."
    if known:
        return "medium", "AO-RISK-005", f"Will be updated and {known}."
    if dependents is None:
        return "medium", "AO-RISK-005", (
            "Will be updated and its dependents cannot be determined.")
    return "low", "AO-RISK-006", "Will be updated; no dependents were observed."


def assess(plan: Plan, impact: ImpactReport) -> RiskReport:
    """Assess every managed change, including those beyond the impact budgets."""
    changes = {change.index: change for change in plan.changes}
    seeds = {seed.resource_index: seed for seed in impact.seeds}
    # A truncated graph can hide dependents of any resource.
    incomplete_graph = plan.dependency_graph is None or plan.dependency_graph.budget_exhausted
    assessments = []
    for change in plan.changes:
        if change.mode != "managed" or change.operation in ("no-op", "read", "unsupported"):
            continue
        dependents = _dependents(seeds.get(change.index), changes)
        if dependents is not None and incomplete_graph:
            dependents = (dependents[0], dependents[1], True) if dependents[1] else None
        attention, rule, reason = _classify(change, dependents)
        assessments.append(Assessment(
            change.index, change.operation, attention, rule, reason,
            dependents[0] if dependents else None,
            dependents[1] if dependents else None,
            dependents[2] if dependents else False,
        ))
    assessments.sort(key=lambda item: (
        LEVELS.index(item.attention), -(item.total_dependents or 0), item.resource_index))
    counts = Counter(item.attention for item in assessments)
    return RiskReport(
        overall=assessments[0].attention if assessments else "none",
        counts={level: counts[level] for level in LEVELS},
        assessments=tuple(assessments),
    )
