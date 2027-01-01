"""Reading of planned Azure values, shared by the rules that compare settings.

Values stay in memory. Only a `Signal`, a rule with a fixed sentence, leaves these modules.
"""

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class Signal:
    attention: str
    rule_id: str
    reason: str
    # Its usual attention, and the team rule that changed it.
    adjusted_from: str = ""
    adjusted_by: str = ""
    # Where it was seen: "plan" or "azure".
    source: str = "plan"


@dataclass(frozen=True, slots=True)
class Setting:
    """One attribute whose value can be weak; `weak` returns None if it cannot tell."""

    rule_id: str
    attention: str
    reason: str
    path: str
    kinds: frozenset[str]
    weak: Callable[[object], bool | None]
    new: bool = False


@dataclass(frozen=True, slots=True)
class Resource:
    kind: str
    # Empty for a new resource.
    before: dict[str, Any]
    after: dict[str, Any]
    unknown: dict[str, Any]
    new: bool


def values(value: object, path: str) -> list[object]:
    """Every value at a dotted path; nested blocks are lists of objects."""
    found = [value]
    for name in path.split("."):
        found = [item[name] for item in flat(found) if isinstance(item, dict) and name in item]
    return found


def flat(values: Iterable[object]) -> Iterator[object]:
    for value in values:
        if isinstance(value, list):
            yield from flat(value)
        else:
            yield value


def strings(value: object, path: str) -> list[str]:
    return [item for item in flat(values(value, path)) if isinstance(item, str) and item]


def is_unknown(mask: object, path: str) -> bool:
    """Whether the value, one of its parts or a block that contains it is not known yet."""
    level = [mask]
    for name in path.split("."):
        items = list(flat(level))
        if any(item is True for item in items):
            return True
        level = [item[name] for item in items if isinstance(item, dict) and name in item]
    return any(_any_true(item) for item in level)


def _any_true(mask: object) -> bool:
    if isinstance(mask, dict):
        return any(_any_true(item) for item in mask.values())
    if isinstance(mask, list):
        return any(_any_true(item) for item in mask)
    return mask is True


def is_true(value: object) -> bool | None:
    return bool(value) if value is None or isinstance(value, bool) else None


def is_false(value: object) -> bool | None:
    return not value if value is None or isinstance(value, bool) else None


def one_of(*weak: str) -> Callable[[object], bool | None]:
    def check(value: object) -> bool | None:
        return value.lower() in weak if isinstance(value, str) and value else None
    return check


def kinds(names: str) -> frozenset[str]:
    return frozenset(f"azurerm_{name}" for name in names.split())


UNCLEAR = "Whether it weakens a setting"


def unclear(rule_id: str, what: str = UNCLEAR) -> Signal:
    return Signal("medium", rule_id, f"{what} cannot be determined from the plan.")


def by_kind(settings: Iterable[Setting]) -> dict[str, list[Setting]]:
    result: dict[str, list[Setting]] = {}
    for setting in settings:
        for kind in setting.kinds:
            result.setdefault(kind, []).append(setting)
    return result


def weak_settings(item: Resource, table: dict[str, list[Setting]]) -> Iterator[Signal]:
    for setting in table.get(item.kind, ()):
        if item.new and not setting.new:
            continue
        before = [setting.weak(value) for value in values(item.before, setting.path)]
        if not item.new and (not before or before.count(False) != len(before)):
            # Already weak, or nothing proves that it was not: do not blame this change.
            continue
        if is_unknown(item.unknown, setting.path):
            yield unclear(setting.rule_id)
            continue
        # A block that is removed leaves its settings unset.
        after = [setting.weak(value) for value in values(item.after, setting.path) or [None]]
        if True in after:
            yield Signal(setting.attention, setting.rule_id, setting.reason)
        elif None in after and not item.new:
            yield unclear(setting.rule_id)


# Receives the values before and after, the latter empty if unset; None if it cannot tell.
Loses = Callable[[list[object], list[object]], bool | None]


@dataclass(frozen=True, slots=True)
class Comparison:
    rule_id: str
    attention: str
    reason: str
    path: str
    kinds: frozenset[str]
    loses: Loses
    # Meaning of a value that is no longer set: "lost", "unclear" or "ignore".
    unset: str = "unclear"
    # A setting that must stay the same, because it changes what the quantity means.
    same: str = ""


def less(read: Callable[[object], float | None]) -> Loses:
    def loses(before: list[object], after: list[object]) -> bool | None:
        old = read(before[0])
        if old is None:
            return None
        if not after:
            return old > 0
        new = read(after[0])
        return None if new is None else new < old
    return loses


def number(value: object) -> float | None:
    return value if isinstance(value, int | float) and not isinstance(value, bool) else None


def level(*names: str) -> Callable[[object], float | None]:
    """Order of a named level, from the weakest."""
    def read(value: object) -> float | None:
        name = value.lower() if isinstance(value, str) else ""
        return names.index(name) if name in names else None
    return read


def compared_by_kind(comparisons: Iterable[Comparison]) -> dict[str, list[Comparison]]:
    result: dict[str, list[Comparison]] = {}
    for comparison in comparisons:
        for kind in comparison.kinds:
            result.setdefault(kind, []).append(comparison)
    return result


def compare(
    item: Resource, table: dict[str, list[Comparison]], what: str = UNCLEAR,
) -> Iterator[Signal]:
    """Signals for what a change reduces."""
    for rule in table.get(item.kind, ()):
        before = [value for value in values(item.before, rule.path) if value is not None]
        if not before or rule.loses(before, []) is False:
            continue
        if rule.same and (is_unknown(item.unknown, rule.same) or (
                values(item.before, rule.same) != values(item.after, rule.same))):
            continue
        if is_unknown(item.unknown, rule.path):
            yield unclear(rule.rule_id, what)
            continue
        after = [value for value in values(item.after, rule.path) if value is not None]
        if before == after:
            continue
        lost = (rule.loses(before, after) if after or rule.unset == "lost"
                else None if rule.unset == "unclear" else False)
        if lost:
            yield Signal(rule.attention, rule.rule_id, rule.reason)
        elif lost is None:
            yield unclear(rule.rule_id, what)
