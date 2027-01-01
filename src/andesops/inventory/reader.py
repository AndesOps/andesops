"""Read the answer of Azure Resource Graph, which has only what connects resources."""

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_INVENTORY_BYTES = 128 * 1024 * 1024
COLUMNS = frozenset({"id", "type", "links", "hosts", "principals", "scope", "part_of"})
ROLE = "microsoft.authorization/roleassignments"
KIND = re.compile(r"[a-z0-9.-]+(/[a-z0-9._-]+)+")


class InventoryError(Exception):
    """An invalid or incomplete inventory; messages must not contain input values."""


@dataclass(frozen=True, slots=True)
class CloudResource:
    id: str
    # In lower case, such as microsoft.network/networkinterfaces.
    kind: str
    # The rest is also in lower case: identifiers and names of services that it mentions.
    links: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    # The identities that it uses, or the one that receives a role.
    principals: tuple[str, ...] = ()
    # Where a role applies; empty for anything else.
    scope: str = ""


@dataclass(frozen=True, slots=True)
class Inventory:
    resources: tuple[CloudResource, ...]


def _identifier(value: object) -> str:
    if (not isinstance(value, str) or len(value) > 2048 or not value.isprintable()
            or not value.startswith("/")):
        raise InventoryError("The inventory has an invalid resource identifier.")
    return value.rstrip("/")


def _texts(value: object) -> tuple[str, ...]:
    # Azure writes null when nothing matches.
    if value is None:
        return ()
    if not isinstance(value, list) or not all(
            isinstance(item, str) and item.isprintable() for item in value):
        raise InventoryError("The inventory has an invalid resource.")
    return tuple(sorted({item.lower().rstrip("/") for item in value}))


def _resource(row: object) -> CloudResource:
    if not isinstance(row, dict) or not row.keys() >= COLUMNS:
        raise InventoryError("The inventory was not made with the query of andesops inventory.")
    identifier, kind, scope = _identifier(row["id"]), row["type"], row["scope"] or ""
    if not isinstance(kind, str) or not KIND.fullmatch(kind.lower()) or not isinstance(scope, str):
        raise InventoryError("The inventory has an invalid resource.")
    if row["part_of"]:
        identifier, kind = _identifier(row["part_of"]), "microsoft.network/privateendpoints"
    return CloudResource(identifier, kind.lower(), _texts(row["links"]), _texts(row["hosts"]),
                         _texts(row["principals"]), scope.lower().rstrip("/"))


def parse_inventory(pages: Iterable[object]) -> Inventory:
    """Join the pages of one answer, which must have every resource that Azure counted."""
    total = 0
    seen: dict[str, CloudResource] = {}
    for page in pages:
        if not isinstance(page, dict) or not isinstance(page.get("data"), list):
            raise InventoryError("The inventory is not an answer of Azure Resource Graph.")
        # The API and the command `az graph query` write the same number with different names.
        count: Any = page.get("totalRecords", page.get("total_records"))
        if not isinstance(count, int) or isinstance(count, bool):
            raise InventoryError("The inventory does not say how many resources it must have.")
        total = max(total, count)
        for row in page["data"]:
            resource = _resource(row)
            seen[row["id"].lower()] = resource
    # Azure can say that nothing was truncated although there are more pages.
    if len(seen) < total:
        raise InventoryError(f"The inventory has {len(seen)} of {total} resources. Save it again "
                             "with andesops inventory --save, which asks for every page.")
    return Inventory(tuple(seen[key] for key in sorted(seen)))


def load_inventory(paths: Iterable[Path]) -> Inventory:
    pages = []
    for path in paths:
        try:
            with path.open("rb") as source:
                raw = source.read(MAX_INVENTORY_BYTES + 1)
            if len(raw) > MAX_INVENTORY_BYTES:
                raise InventoryError("The inventory exceeds the supported file size.")
            # From bytes, so that the encodings that Windows uses are recognized.
            pages.append(json.loads(raw))
        except (OSError, ValueError, RecursionError):
            # Never print original exceptions: they can expose paths or content.
            raise InventoryError("Unable to read or parse the inventory.") from None
    return parse_inventory(pages)
