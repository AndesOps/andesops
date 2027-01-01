"""Apply to each resource the rules of its provider."""

from collections.abc import Callable, Iterator
from typing import Any

from andesops.rules import entra
from andesops.rules.azure import capacity, exposure, protection, settings
from andesops.rules.evidence import Resource, Signal

# Resources of azapi arrive here with their azurerm type.
_CHECKS: dict[str, tuple[Callable[[Resource], Iterator[Signal]], ...]] = {
    "azurerm": (exposure.signals, settings.signals, protection.signals, capacity.signals),
    "azuread": (entra.signals,),
}


def weakened(kind: str, change: dict[str, Any]) -> tuple[Signal, ...]:
    """Signals for one resource that will exist afterwards, without repeating any."""
    after = change.get("after")
    checks = _CHECKS.get(kind.partition("_")[0])
    if checks is None or not isinstance(after, dict):
        return ()
    before, unknown = change.get("before"), change.get("after_unknown")
    item = Resource(kind, before if isinstance(before, dict) else {}, after,
                     unknown if isinstance(unknown, dict) else {}, not isinstance(before, dict))
    # Several settings can share a sentence, such as two kinds of keys in one resource.
    return tuple(dict.fromkeys(signal for check in checks for signal in check(item)))
