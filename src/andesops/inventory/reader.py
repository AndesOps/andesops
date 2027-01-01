"""Read the answer of Azure Resource Graph. Only identifiers are kept."""

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

MAX_INVENTORY_BYTES = 32 * 1024 * 1024
RESOURCE = re.compile(r"/subscriptions/[^/]+/resourcegroups/[^/]+/providers/[^/]+(/[^/]+/[^/]+)+",
                      re.I)
NETWORK = re.compile(r"/subscriptions/[^/]+/resourcegroups/[^/]+/providers/microsoft\.network"
                     r"/virtualnetworks/[^/]+", re.I)


class InventoryError(Exception):
    """An invalid or incomplete inventory; messages must not contain input values."""


@dataclass(frozen=True, slots=True)
class CloudResource:
    id: str
    # In lower case, such as microsoft.network/networkinterfaces.
    kind: str
    # The networks and subnets that it mentions, in lower case.
    links: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Inventory:
    resources: tuple[CloudResource, ...]


def _identifier(value: object) -> str:
    if (not isinstance(value, str) or len(value) > 2048 or not value.isprintable()
            or not RESOURCE.fullmatch(value)):
        raise InventoryError("The inventory has an invalid resource identifier.")
    return value


def _resource(row: object) -> CloudResource:
    if not isinstance(row, dict) or not {"id", "type", "links", "part_of"} <= row.keys():
        raise InventoryError("The inventory was not made with the query of andesops inventory.")
    links = [] if row["links"] is None else row["links"]
    if not isinstance(row["type"], str) or not isinstance(links, list) or not all(
            isinstance(link, str) for link in links):
        raise InventoryError("The inventory has an invalid resource.")
    identifier, kind = _identifier(row["id"]), row["type"].lower()
    if row["part_of"]:
        identifier, kind = _identifier(row["part_of"]), "microsoft.network/privateendpoints"
    return CloudResource(identifier, kind, tuple(sorted(
        {link.lower() for link in links if NETWORK.match(link)})))


def parse_inventory(pages: Iterable[object]) -> Inventory:
    """Join the pages of one answer, which must have every resource that Azure counted."""
    total = 0
    seen: dict[str, CloudResource] = {}
    for page in pages:
        if not isinstance(page, dict) or not isinstance(page.get("data"), list):
            raise InventoryError("The inventory is not an answer of Azure Resource Graph.")
        # The API and the command `az graph query` write the same number with different names.
        count = page.get("totalRecords", page.get("total_records"))
        if not isinstance(count, int) or isinstance(count, bool):
            raise InventoryError("The inventory does not say how many resources it must have.")
        total = max(total, count)
        for row in page["data"]:
            resource = _resource(row)
            seen[str(row["id"]).lower()] = resource
    # Azure can say that nothing was truncated although there are more pages.
    if len(seen) < total:
        raise InventoryError(f"The inventory has {len(seen)} of {total} resources. Save the next "
                             "page with --skip, and use --inventory once for each file.")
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
