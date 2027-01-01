"""Bounded reachability over observed dependency evidence, never runtime prediction."""

from collections import deque
from dataclasses import dataclass

from andesops.terraform.dependencies import Dependency
from andesops.terraform.plan import Plan

# Read/no-op operations and state-only moves are not impact seeds.
IMPACT_OPERATIONS = frozenset({
    "create", "update", "delete", "replace-delete-first", "replace-create-first",
    "forget", "create-then-forget", "forget-then-create",
})
MAX_IMPACT_SEEDS = 1_000
MAX_IMPACT_PAIRS = 10_000
MAX_TRAVERSAL_STEPS = 100_000
MAX_IMPACT_HOPS = 16


@dataclass(frozen=True, slots=True)
class PotentialImpact:
    resource_index: int
    distance: int
    path: tuple[Dependency, ...]


@dataclass(frozen=True, slots=True)
class SeedImpact:
    resource_index: int
    operation: str
    mapped: bool
    affected: tuple[PotentialImpact, ...] = ()
    depth_limited: bool = False
    budget_limited: bool = False


@dataclass(frozen=True, slots=True)
class ImpactReport:
    available: bool
    cycle_observed: bool | None
    seed_count: int
    unmapped_seed_count: int
    omitted_seed_count: int
    seeds: tuple[SeedImpact, ...]
    traversal_steps: int
    budget_exhausted: bool


@dataclass(slots=True)
class _Budget:
    steps: int = 0
    pairs: int = 0
    exhausted: bool = False


def _has_cycle(adjacency: dict[int, list[Dependency]]) -> bool:
    """Iterative Kahn traversal; a cycle in observed evidence is not an outage."""
    indegrees = dict.fromkeys(adjacency, 0)
    for edges in adjacency.values():
        for edge in edges:
            indegrees[edge.dependent_index] += 1
    queue = deque(index for index, degree in indegrees.items() if degree == 0)
    removed = 0
    while queue:
        index = queue.popleft()
        removed += 1
        for edge in adjacency[index]:
            target = edge.dependent_index
            indegrees[target] -= 1
            if indegrees[target] == 0:
                queue.append(target)
    return removed != len(indegrees)


def _path_to(index: int, parents: dict[int, Dependency]) -> tuple[Dependency, ...]:
    path: list[Dependency] = []
    while index in parents:
        edge = parents[index]
        path.append(edge)
        index = edge.dependency_index
    return tuple(reversed(path))


def _walk_seed(
    index: int, operation: str, adjacency: dict[int, list[Dependency]], budget: _Budget,
) -> SeedImpact:
    if index not in adjacency:
        return SeedImpact(index, operation, mapped=False)
    # Reverse graph: from changed dependency to its dependents.
    distance = {index: 0}
    parents: dict[int, Dependency] = {}
    queue = deque([index])
    depth_limited = False
    while queue and not budget.exhausted:
        current = queue.popleft()
        for edge in adjacency[current]:
            if budget.steps >= MAX_TRAVERSAL_STEPS:
                budget.exhausted = True
                break
            budget.steps += 1
            target = edge.dependent_index
            if target in distance:
                continue
            if distance[current] >= MAX_IMPACT_HOPS:
                depth_limited = True
                continue
            if budget.pairs >= MAX_IMPACT_PAIRS:
                budget.exhausted = True
                break
            budget.pairs += 1
            distance[target] = distance[current] + 1
            parents[target] = edge
            queue.append(target)
    affected = tuple(
        PotentialImpact(target, distance[target], _path_to(target, parents))
        for target in sorted(parents, key=lambda target: (distance[target], target))
    )
    return SeedImpact(index, operation, True, affected, depth_limited, budget.exhausted)


def build_impact(plan: Plan) -> ImpactReport:
    graph = plan.dependency_graph
    available = graph is not None and graph.available
    adjacency: dict[int, list[Dependency]] = {}
    if graph is not None and graph.available:
        adjacency = {index: [] for index in graph.nodes}
        for edge in graph.edges:
            adjacency[edge.dependency_index].append(edge)
        for edges in adjacency.values():
            edges.sort(key=lambda edge: edge.dependent_index)
    cycle = _has_cycle(adjacency) if available else None

    candidates = tuple(
        change for change in plan.changes
        if change.mode == "managed" and change.operation in IMPACT_OPERATIONS
    )
    budget = _Budget()
    results: list[SeedImpact] = []
    for change in candidates:
        if len(results) >= MAX_IMPACT_SEEDS or budget.exhausted:
            budget.exhausted = True
            break
        results.append(_walk_seed(change.index, change.operation, adjacency, budget))
    return ImpactReport(
        available=available,
        cycle_observed=cycle,
        seed_count=len(candidates),
        unmapped_seed_count=sum(change.index not in adjacency for change in candidates),
        omitted_seed_count=len(candidates) - len(results),
        seeds=tuple(results),
        traversal_steps=budget.steps,
        budget_exhausted=budget.exhausted,
    )
