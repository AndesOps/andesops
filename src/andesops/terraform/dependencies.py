"""Conservative, plan-only dependency evidence from configuration and prior state."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterator, Set
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from andesops.terraform.graph_file import GraphError, TerraformGraph

if TYPE_CHECKING:
    from andesops.terraform.plan import Change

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
# (resource index, evidence kind when the reference passed through something else, or "")
Target = tuple[int, str]
Group = list[str] | None
# Travels with the targets of a resource whose configuration could not be fully followed.
GAP: Target = (-1, "")
MODULE = "module_reference"
DATA = "data_source_reference"
STATE = "prior_state"
GRAPH = "terraform_graph"
REMOVABLE = frozenset({"delete", "forget"})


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
    unresolved_dependent_count: int = 0
    invalid_reference_groups: int = 0
    budget_exhausted: bool = False
    # Whether the output of terraform graph was used too.
    graph_used: bool = False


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


def _config_address(address: str) -> str:
    """The address without instance keys, as dependencies are recorded in the state."""
    parts = _split_address(address)
    if parts is None:
        return ""
    return "".join(f"module.{name}." for name, _ in parts[0]) + parts[1]


def resource_type(address: str) -> str:
    """Return the type in a managed resource address, or an empty string."""
    parts = _split_address(address)
    return "" if parts is None or parts[1].startswith("data.") else parts[1].split(".")[0]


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


def _state_records(raw: dict[str, object]) -> dict[str, tuple[str, ...]]:
    """Read which resources each existing object depends on, never its attribute values.

    Terraform records every ancestor, not only direct dependencies. While planning it
    merges the dependencies of the last apply with those of the current configuration,
    so the record also covers references through locals and removed resources.
    """
    records: dict[str, tuple[str, ...]] = {}
    repeated: set[str] = set()
    entries = 0
    values = _mapping(_mapping(raw.get("prior_state")).get("values"))
    stack = [_mapping(values.get("root_module"))]
    while stack:
        module = stack.pop()
        children, resources = module.get("child_modules"), module.get("resources")
        if isinstance(children, list):
            stack.extend(_mapping(child) for child in children)
        for item in resources if isinstance(resources, list) else []:
            resource = _mapping(item)
            address = resource.get("address")
            group = _reference_group(resource.get("depends_on", []))
            if not isinstance(address, str) or "deposed_key" in resource or group is None:
                continue
            entries += len(group)
            if entries > MAX_REFERENCE_ENTRIES:
                return {}
            if address in records:
                repeated.add(address)
            records[address] = tuple(group)
    return {address: found for address, found in records.items() if address not in repeated}


class _Exhausted(Exception):
    """A processing budget was reached; evidence collected so far is retained."""


class _Resolver:
    def __init__(
        self, root: dict[str, Any], changes: tuple[Change, ...],
        records: dict[str, tuple[str, ...]],
    ) -> None:
        self.root = root
        self.records = records
        self.removed: dict[int, Change] = {}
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
        if declaration is None and self._was_removed(change, scope, base):
            self.nodes[scope, base][key] = change
            self.removed[change.index] = change
            return
        if declaration is None or declaration["mode"] != change.mode:
            return
        self.nodes[scope, base][key] = change
        for depth in range(len(scope)):
            self.children[scope[:depth], scope[depth][0]].add(scope[depth][1])
            self.within[scope[: depth + 1]].add(change.index)

    def _was_removed(self, change: Change, scope: Scope, base: str) -> bool:
        """Accept only objects recorded in state whose declaration is really gone."""
        declared = self.module(scope).get("resources", [])
        return (
            change.operation in REMOVABLE
            and change.address in self.records
            and isinstance(declared, list)
            and not any(_mapping(item).get("address", base) == base for item in declared)
        )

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
            return {GAP}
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
                if chain[0].startswith("local."):
                    self.unresolved_locals += 1
                    targets.add(GAP)
        if group and not targets - {GAP}:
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
                if instances:
                    return {(change.index, "") for change in instances.values()}
                return self._data_source(scope, match[1])
            if match[2] in instances:
                return {(instances[match[2]].index, "")}
        return None

    def _data_source(self, scope: Scope, base: str) -> frozenset[Target] | None:
        """Follow a data source that was already read and so has no change entry."""
        path = tuple(name for name, _ in scope)
        if path not in self.declared:
            self.declared[path] = _declarations(self.module(scope))
        declaration = self.declared[path].get(base)
        if declaration is None or declaration["mode"] != "data":
            return None
        groups = list(_resource_groups(declaration))
        return self._crossing(
            (scope, "data", base), scope,
            [group for kind, group in groups if kind != "explicit_depends_on"],
            [group for kind, group in groups if kind == "explicit_depends_on"], DATA)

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
                targets |= {(index, MODULE) for index in inside}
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
        references: list[Group], depends_on: list[Group], kind: str = MODULE,
    ) -> frozenset[Target]:
        if cache_key not in self.cache:
            self.cache[cache_key] = frozenset()  # Terminates malformed cyclic input.
            found: set[Target] = set()
            for group in references:
                found |= self.resolve(scope, group)
            for group in depends_on:
                found |= self.resolve(scope, group, explicit=True)
            self.cache[cache_key] = frozenset(
                (index, kind if index >= 0 else "") for index, _ in found)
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


def _shared_instance(source: Scope, target: Scope) -> bool:
    """A module instance cannot depend on another instance of the same call."""
    for (name, key), (other, other_key) in zip(source, target, strict=False):
        if name != other:
            return True
        if key != other_key:
            return False
    return True


def _add_graph_evidence(
    resolver: _Resolver, recorded: TerraformGraph, incomplete: set[int],
    evidence: dict[tuple[int, int], set[str]],
) -> set[int]:
    """Add what Terraform follows and the JSON plan leaves out, such as locals.

    The graph has no instances, so a pair that the configuration already explains keeps its
    more precise answer. Return the resources whose dependencies are now all known.
    """
    by_config: dict[str, list[tuple[Scope, Change]]] = {}
    for (scope, base), instances in resolver.nodes.items():
        prefix = "".join(f"module.{name}." for name, _ in scope)
        by_config.setdefault(prefix + base, []).extend(
            (scope, change) for change in instances.values()
            if change.index not in resolver.removed)
    if any(address not in recorded.needs for address, items in by_config.items()
           if any(change.mode == "managed" for _, change in items)):
        raise GraphError("The graph does not have every resource of the plan. Save both again "
                         "from the same configuration.")

    complete: set[int] = set()
    for address, sources in by_config.items():
        if address not in recorded.needs:
            continue
        # A data source that was already read is not in the plan, but what it needs is.
        targets: list[str] = []
        seen = {address}
        pending = list(recorded.needs[address])
        while pending:
            name = pending.pop()
            if name not in seen:
                seen.add(name)
                if by_config.get(name):
                    targets.append(name)
                else:
                    pending += recorded.needs.get(name, ())
        resolver._spend(len(seen))
        pairs = {name: [(source.index, target.index) for scope, source in sources
                        for other, target in by_config[name] if _shared_instance(scope, other)]
                 for name in sorted(targets)}
        partial: set[int] = set()
        for found in pairs.values():
            resolver._spend(len(found))
            explained = [pair in evidence for pair in found]
            if any(explained):
                # Some other instance could still be used through what was not followed.
                partial |= {pair[0] for pair, known in zip(found, explained, strict=True)
                            if not known}
                continue
            if len(evidence) + len(found) > MAX_GRAPH_EDGES:
                raise _Exhausted
            for pair in found:
                evidence[pair].add(GRAPH)
        complete |= {source.index for _, source in sources} - partial
    return complete & incomplete


def _add_state_evidence(
    resolver: _Resolver, incomplete: set[int], evidence: dict[tuple[int, int], set[str]],
) -> None:
    """Add recorded dependencies only where the configuration cannot answer.

    That is the case for removed resources and for resources with an unresolved
    reference. Recorded ancestors already reachable through other edges are skipped,
    so that indirect dependencies are not reported as direct ones.
    """
    if not incomplete and not resolver.removed:
        return
    nodes: list[tuple[Scope, Change]] = []
    by_config: dict[str, list[tuple[Scope, Change]]] = defaultdict(list)
    for (scope, base), instances in resolver.nodes.items():
        prefix = "".join(f"module.{name}." for name, _ in scope)
        for change in instances.values():
            nodes.append((scope, change))
            by_config[prefix + base].append((scope, change))
    direct: dict[int, set[int]] = defaultdict(set)
    for pair in evidence:
        direct[pair[0]].add(pair[1])

    # A move renames the resource but not the records of its dependents. If something else
    # now uses the old address, both are kept: an extra dependent is safer than a lost one.
    renamed: dict[str, set[str]] = defaultdict(set)
    for _, change in nodes:
        if change.previous_address is not None:
            renamed[_config_address(change.previous_address)].add(_config_address(change.address))
    cache: dict[int, frozenset[str]] = {}

    def recorded(change: Change) -> frozenset[str]:
        """Recorded ancestors that are still in the plan, by their current address."""
        if change.index not in cache:
            found = resolver.records.get(change.address, ())
            resolver._spend(len(found))
            cache[change.index] = frozenset(
                current for address in found for current in (address, *renamed.get(address, ()))
                if current in by_config)
        return cache[change.index]

    # Dependencies come before their dependents, because each record lists all ancestors.
    nodes.sort(key=lambda node: (len(recorded(node[1])), node[1].index))
    reachable: dict[int, set[int]] = {}
    for scope, change in nodes:
        source = change.index
        reached: set[int] = set()
        for index in direct[source]:
            reached |= {index} | reachable.get(index, set())
        everything = source in incomplete or source in resolver.removed
        candidates = {
            target.index: target
            for address in sorted(recorded(change))
            for other, target in by_config.get(address, ())
            if target.index != source and _shared_instance(scope, other)
            and (everything or target.index in resolver.removed)
        }
        resolver._spend(len(recorded(change)) + len(candidates))
        for target in sorted(
            candidates.values(), key=lambda item: (-len(recorded(item)), item.index)
        ):
            if target.index in reached:
                continue
            if len(evidence) >= MAX_GRAPH_EDGES:
                raise _Exhausted
            evidence[source, target.index].add(STATE)
            reached |= {target.index} | reachable.get(target.index, set())
        resolver._spend(len(reached))
        reachable[source] = reached


def build_graph(
    raw: dict[str, object], changes: tuple[Change, ...], recorded: TerraformGraph | None = None,
) -> DependencyGraph:
    config = raw.get("configuration")
    if not isinstance(config, dict) or not isinstance(config.get("root_module"), dict):
        return DependencyGraph(available=False)
    root = config["root_module"]
    if not isinstance(root.get("resources", []), list):
        return DependencyGraph(available=False)

    records = _state_records(raw)
    resolver = _Resolver(root, changes, records)
    evidence: dict[tuple[int, int], set[str]] = defaultdict(set)
    inherited: dict[Scope, list[tuple[str, set[Target]]]] = {}
    incomplete: set[int] = set()
    followed: set[int] = set()
    exhausted = False
    try:
        for (scope, base), instances in resolver.nodes.items():
            if any(change.index in resolver.removed for change in instances.values()):
                continue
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
                    for index, crossing in sorted(targets):
                        if index == GAP[0]:
                            incomplete.add(source.index)
                            continue
                        if index == source.index:
                            continue
                        pair = (source.index, index)
                        if pair not in evidence and len(evidence) >= MAX_GRAPH_EDGES:
                            raise _Exhausted
                        evidence[pair].add(
                            crossing
                            if crossing and kind == "configuration_reference" else kind)
        if recorded is not None:
            followed = _add_graph_evidence(resolver, recorded, incomplete, evidence)
        _add_state_evidence(resolver, incomplete, evidence)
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
        unresolved_dependent_count=sum(
            change.index in incomplete - followed and change.address not in records
            for change in changes),
        invalid_reference_groups=resolver.invalid,
        budget_exhausted=exhausted,
        graph_used=recorded is not None,
    )
