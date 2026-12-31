"""Conservative, plan-only dependency evidence across instances and modules."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterator, Set
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from andesops.plan import Change

_NAME = r"[^\W\d][\w-]*"
_KEY = r'\[(?:[0-9]+|"(?:[^"\\]|\\.)*")\]'
_MODULE_STEP = re.compile(rf"module\.({_NAME})({_KEY})?\.")
_RESOURCE = re.compile(rf"((?:data\.)?{_NAME}\.{_NAME})({_KEY})?")
_VARIABLE = re.compile(rf"var\.({_NAME})")
_MODULE_REFERENCE = re.compile(rf"module\.({_NAME})({_KEY})?(?:\.({_NAME}))?")
MAX_GRAPH_EDGES = 20_000
MAX_REFERENCE_ENTRIES = 100_000
MAX_RESOLUTION_STEPS = 1_000_000

# One (call name, instance key) pair per module level; the root module is ().
Scope = tuple[tuple[str, str], ...]
# (resource index, whether a module boundary was crossed to reach it)
Target = tuple[int, bool]
Group = list[str] | None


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
    unresolved_local_references: int = 0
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
            # Terraform may emit both fields, e.g. when an operand is short-circuited.
            if isinstance(item.get("references"), list):
                yield _reference_group(item["references"])
                continue
            if "constant_value" in item:
                # A literal can itself contain a key named references.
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
    for group in _expansion_groups(resource):
        yield "configuration_reference", group


def _split_address(address: str) -> tuple[Scope, str, str] | None:
    """Tokenize an absolute address; quoted instance keys may contain any character."""
    scope: list[tuple[str, str]] = []
    position = 0
    while step := _MODULE_STEP.match(address, position):
        scope.append((step[1], step[2] or ""))
        position = step.end()
    resource = _RESOURCE.fullmatch(address, position)
    if resource is None:
        return None
    return tuple(scope), resource[1], resource[2] or ""


def _reference_chains(group: list[str]) -> Iterator[list[str]]:
    """Group each traversal with the shorter steps Terraform emits right after it."""
    chain: list[str] = []
    for reference in group:
        if chain and chain[-1].startswith((f"{reference}.", f"{reference}[")):
            chain.append(reference)
            continue
        if chain:
            yield chain
        chain = [reference]
    if chain:
        yield chain


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _expansion_groups(config: dict[str, Any]) -> Iterator[Group]:
    for field in ("count_expression", "for_each_expression"):
        if field in config:
            yield from _expression_groups(config[field])


def _declarations(module: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Return well-formed resource declarations with an unambiguous address."""
    resources = module.get("resources", [])
    if not isinstance(resources, list):
        return {}
    items = [r for r in resources if isinstance(r, dict) and isinstance(r.get("address"), str)]
    counts = Counter(item["address"] for item in items)
    return {
        item["address"]: item
        for item in items
        if counts[item["address"]] == 1
        and item.get("mode") in ("managed", "data")
        and isinstance(item.get("type"), str)
        and isinstance(item.get("name"), str)
        and f"{'data.' if item['mode'] == 'data' else ''}{item['type']}.{item['name']}"
        == item["address"]
    }


class _Exhausted(Exception):
    """A processing budget was reached; evidence collected so far is retained."""


class _Resolver:
    def __init__(self, root: dict[str, Any], changes: tuple[Change, ...]) -> None:
        self.root = root
        self.nodes: dict[tuple[Scope, str], dict[str, Change]] = defaultdict(dict)
        self.children: dict[tuple[Scope, str], set[str]] = defaultdict(set)
        self.within: dict[Scope, set[int]] = defaultdict(set)
        self.declared: dict[tuple[str, ...], dict[str, dict[str, Any]]] = {}
        self.cache: dict[tuple[Scope, str, str], frozenset[Target]] = {}
        self.seen = self.steps = 0
        self.unresolved = self.unmatched = self.unresolved_locals = self.invalid = 0

        # Ambiguous addresses (e.g. deposed replacements) cannot identify one node.
        counts = Counter(change.address for change in changes)
        for change in changes:
            if (
                counts[change.address] == 1
                and not change.moved
                and not change.deposed
                and change.mode in ("managed", "data")
                and change.operation != "unsupported"
                and (parts := _split_address(change.address)) is not None
            ):
                self._add(change, *parts)

    def _add(self, change: Change, scope: Scope, base: str, key: str) -> None:
        # Terraform omits expansion expressions it can neither evaluate nor trace, such
        # as toset(["a"]), so instance keys are not checked against the configuration.
        path = tuple(name for name, _ in scope)
        if path not in self.declared:
            self.declared[path] = _declarations(self.module(scope))
        declaration = self.declared[path].get(base)
        if declaration is None or declaration["mode"] != change.mode:
            return
        self.nodes[scope, base][key] = change
        for depth in range(len(scope)):
            self.children[scope[:depth], scope[depth][0]].add(scope[depth][1])
            self.within[scope[: depth + 1]].add(change.index)

    def module(self, scope: Scope) -> dict[str, Any]:
        module = self.root
        for name, _ in scope:
            call = _mapping(_mapping(module.get("module_calls")).get(name))
            module = _mapping(call.get("module"))
        return module

    def call(self, scope: Scope) -> dict[str, Any] | None:
        call = _mapping(self.module(scope[:-1]).get("module_calls")).get(scope[-1][0])
        return call if isinstance(call, dict) else None

    def _spend(self, amount: int) -> None:
        self.steps += amount
        if self.steps > MAX_RESOLUTION_STEPS:
            raise _Exhausted

    def resolve(self, scope: Scope, group: Group, *, explicit: bool = False) -> set[Target]:
        """Resolve one reference group as seen from inside a module instance."""
        targets: set[Target] = set()
        if group is None:
            self.invalid += 1
            return targets
        for chain in _reference_chains(group):
            for reference in chain:
                self.seen += 1
                if self.seen > MAX_REFERENCE_ENTRIES:
                    raise _Exhausted
                # The most specific exact match wins; shorter steps are redundant.
                found = self._lookup(scope, reference, explicit)
                if found is not None:
                    self._spend(len(found))
                    targets |= found
                    break
                self.unmatched += 1
            else:
                self.unresolved_locals += chain[0].startswith("local.")
        if group and not targets:
            self.unresolved += 1
        return targets

    def _lookup(self, scope: Scope, reference: str, explicit: bool) -> Set[Target] | None:
        if match := _VARIABLE.fullmatch(reference):
            return self._variable(scope, match[1])
        if match := _MODULE_REFERENCE.fullmatch(reference):
            return self._module(scope, match[1], match[2], match[3], explicit)
        if match := _RESOURCE.fullmatch(reference):
            instances = self.nodes.get((scope, match[1]), {})
            if match[2] is None:
                # Terraform omits dynamic keys, so this covers every known instance.
                return {(change.index, False) for change in instances.values()} or None
            if match[2] in instances:
                return {(instances[match[2]].index, False)}
        return None

    def _variable(self, scope: Scope, name: str) -> frozenset[Target] | None:
        if not scope:
            return None
        expressions = _mapping((self.call(scope) or {}).get("expressions"))
        if name not in expressions:
            return None
        return self._crossing(
            (scope, "var", name), scope[:-1], list(_expression_groups(expressions[name])), [])

    def _module(
        self, scope: Scope, name: str, key: str | None, output: str | None, explicit: bool,
    ) -> set[Target] | None:
        call = self.call((*scope, (name, "")))
        if call is None:
            return None
        outputs = _mapping(_mapping(call.get("module")).get("outputs"))
        if output is not None and output not in outputs:
            return None
        # A module without resources of its own can still forward its inputs.
        keys = self.children.get((scope, name)) or {""}
        if key is not None:
            keys = keys & {key}
        targets: set[Target] = set()
        for instance in sorted(keys):
            child = (*scope, (name, instance))
            if explicit and output is None:
                inside = self.within.get(child, set())
                self._spend(len(inside))
                targets |= {(index, True) for index in inside}
                continue
            for item in [output] if output is not None else sorted(outputs):
                config = _mapping(outputs[item])
                depends_on = (
                    [_reference_group(config["depends_on"])] if "depends_on" in config else [])
                targets |= self._crossing(
                    (child, "output", item), child,
                    list(_expression_groups(config.get("expression"))), depends_on)
        return targets

    def _crossing(
        self, cache_key: tuple[Scope, str, str], scope: Scope,
        references: list[Group], depends_on: list[Group],
    ) -> frozenset[Target]:
        if cache_key not in self.cache:
            self.cache[cache_key] = frozenset()  # Terminates malformed cyclic input.
            found: set[Target] = set()
            for group in references:
                found |= self.resolve(scope, group)
            for group in depends_on:
                found |= self.resolve(scope, group, explicit=True)
            self.cache[cache_key] = frozenset((index, True) for index, _ in found)
        return self.cache[cache_key]

    def inherited(self, scope: Scope) -> Iterator[tuple[str, set[Target]]]:
        """Dependencies that a module call imposes on everything inside it."""
        for depth in range(1, len(scope) + 1):
            call = self.call(scope[:depth]) or {}
            parent = scope[: depth - 1]
            if "depends_on" in call:
                yield "explicit_depends_on", self.resolve(
                    parent, _reference_group(call["depends_on"]), explicit=True)
            for group in _expansion_groups(call):
                yield "module_reference", self.resolve(parent, group)


def build_graph(raw: dict[str, object], changes: tuple[Change, ...]) -> DependencyGraph:
    config = raw.get("configuration")
    if not isinstance(config, dict) or not isinstance(config.get("root_module"), dict):
        return DependencyGraph(available=False)
    root = config["root_module"]
    if not isinstance(root.get("resources", []), list):
        return DependencyGraph(available=False)

    resolver = _Resolver(root, changes)
    evidence: dict[tuple[int, int], set[str]] = defaultdict(set)
    inherited: dict[Scope, list[tuple[str, set[Target]]]] = {}
    exhausted = False
    try:
        for (scope, base), instances in resolver.nodes.items():
            if scope not in inherited:
                inherited[scope] = list(resolver.inherited(scope))
            declaration = resolver.declared[tuple(name for name, _ in scope)][base]
            found = list(inherited[scope])
            for kind, group in _resource_groups(declaration):
                explicit = kind == "explicit_depends_on"
                found.append((kind, resolver.resolve(scope, group, explicit=explicit)))
            for kind, targets in found:
                for source in instances.values():
                    resolver._spend(len(targets))
                    for index, crossed in sorted(targets):
                        if index == source.index:
                            continue
                        pair = (source.index, index)
                        if pair not in evidence and len(evidence) >= MAX_GRAPH_EDGES:
                            raise _Exhausted
                        evidence[pair].add(
                            "module_reference"
                            if crossed and kind == "configuration_reference" else kind)
    except _Exhausted:
        exhausted = True

    return DependencyGraph(
        available=True,
        nodes=tuple(sorted(
            change.index for items in resolver.nodes.values() for change in items.values())),
        edges=tuple(
            Dependency(source, target, tuple(sorted(kinds)))
            for (source, target), kinds in sorted(evidence.items())
        ),
        unresolved_reference_groups=resolver.unresolved,
        unmatched_reference_entries=resolver.unmatched,
        unresolved_local_references=resolver.unresolved_locals,
        invalid_reference_groups=resolver.invalid,
        budget_exhausted=exhausted,
    )
