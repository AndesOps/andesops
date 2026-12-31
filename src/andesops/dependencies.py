"""Conservative, plan-only dependency evidence for root-module singleton resources."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from andesops.plan import Change

# Deliberately accept only simple root-module addresses in this increment.
_ROOT_ADDRESS = re.compile(r"(?:data\.)?[A-Za-z_][A-Za-z0-9_-]*\.[A-Za-z_][A-Za-z0-9_-]*")
MAX_GRAPH_EDGES = 20_000
MAX_REFERENCE_ENTRIES = 100_000


@dataclass(frozen=True, slots=True)
class Dependency:
    dependent_index: int
    dependency_index: int
    evidence: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DependencyGraph:
    available: bool
    nodes: tuple[int, ...] = ()
    edges: tuple[Dependency, ...] = ()
    unresolved_reference_groups: int = 0
    unmatched_reference_entries: int = 0
    invalid_reference_groups: int = 0
    budget_exhausted: bool = False


def _reference_group(value: object) -> list[str] | None:
    if isinstance(value, list) and all(
        isinstance(item, str) and 0 < len(item) <= 4096 and item.isprintable() for item in value
    ):
        return list(value)
    return None


def _expression_groups(value: object) -> Iterator[list[str] | None]:
    """Walk expression containers, never descend into literal constant values."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            if "constant_value" in item:
                # A literal can itself contain a key named references.
                if "references" in item:
                    yield None
                continue
            if "references" in item and isinstance(item["references"], list):
                yield _reference_group(item["references"])
                continue
            # Nested blocks may themselves have attributes named references.
            stack.extend(reversed(tuple(item.values())))
        elif isinstance(item, list):
            stack.extend(reversed(item))
        elif item is not None:
            yield None


def _resource_groups(resource: dict[str, object]) -> Iterator[tuple[str, list[str] | None]]:
    if "depends_on" in resource:
        yield "explicit_depends_on", _reference_group(resource["depends_on"])
    if "expressions" in resource:
        for group in _expression_groups(resource["expressions"]):
            yield "configuration_reference", group


def build_graph(raw: dict[str, object], changes: tuple[Change, ...]) -> DependencyGraph:
    config = raw.get("configuration")
    if not isinstance(config, dict) or not isinstance(config.get("root_module"), dict):
        return DependencyGraph(available=False)
    root = config["root_module"]
    resources = root.get("resources", [])
    if not isinstance(resources, list):
        return DependencyGraph(available=False)

    # Ambiguous addresses (e.g. deposed replacements) cannot identify one node.
    address_counts = Counter(change.address for change in changes)
    unique = {
        change.address: change
        for change in changes
        if address_counts[change.address] == 1
        and not change.moved
        and not change.deposed
        and change.mode in ("managed", "data")
        and change.operation != "unsupported"
        and _ROOT_ADDRESS.fullmatch(change.address)
    }
    declarations = [
        item for item in resources
        if isinstance(item, dict) and isinstance(item.get("address"), str)
    ]
    declaration_counts = Counter(item["address"] for item in declarations)
    eligible: dict[str, Change] = {}
    for resource in declarations:
        address = resource["address"]
        mode = resource.get("mode")
        resource_type = resource.get("type")
        name = resource.get("name")
        if (
            address in unique
            and declaration_counts[address] == 1
            and "count_expression" not in resource
            and "for_each_expression" not in resource
            and mode == unique[address].mode
            and isinstance(resource_type, str)
            and isinstance(name, str)
            and f"{'data.' if mode == 'data' else ''}{resource_type}.{name}" == address
        ):
            eligible[address] = unique[address]

    evidence: dict[tuple[int, int], set[str]] = defaultdict(set)
    unresolved = unmatched = invalid = seen = 0
    exhausted = False
    for resource in declarations:
        source = eligible.get(resource["address"])
        if source is None:
            continue
        for kind, group in _resource_groups(resource):
            if group is None:
                invalid += 1
                continue
            matched = False
            for reference in group:
                seen += 1
                if seen > MAX_REFERENCE_ENTRIES:
                    exhausted = True
                    break
                # Terraform emits base references alongside attribute traversals.
                # Only exact equality is used; do not guess from string prefixes.
                target = eligible.get(reference)
                if target is None or target.index == source.index:
                    unmatched += 1
                    continue
                pair = (source.index, target.index)
                if pair not in evidence and len(evidence) >= MAX_GRAPH_EDGES:
                    exhausted = True
                    break
                evidence[pair].add(kind)
                matched = True
            if group and not matched:
                unresolved += 1
            if exhausted:
                break
        if exhausted:
            break

    return DependencyGraph(
        available=True,
        nodes=tuple(sorted(change.index for change in eligible.values())),
        edges=tuple(
            Dependency(source, target, tuple(sorted(kinds)))
            for (source, target), kinds in sorted(evidence.items())
        ),
        unresolved_reference_groups=unresolved,
        unmatched_reference_entries=unmatched,
        invalid_reference_groups=invalid,
        budget_exhausted=exhausted,
    )
