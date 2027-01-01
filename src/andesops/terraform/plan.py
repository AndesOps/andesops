"""Read Terraform's machine-readable plan without retaining resource values."""

import json
import re
from dataclasses import dataclass
from pathlib import Path

from andesops.rules.azure import azapi
from andesops.rules.checks import weakened
from andesops.rules.evidence import Signal
from andesops.terraform.dependencies import DependencyGraph, build_graph, resource_type
from andesops.terraform.graph_file import TerraformGraph

TAG_ATTRIBUTES = frozenset({"tags", "tags_all"})
# Text for people; Azure does not use it.
TEXT_ATTRIBUTES = TAG_ATTRIBUTES | {"description", "notes"}
ACTION_REASONS = frozenset({
    "replace_because_cannot_update", "replace_because_tainted", "replace_by_request",
    "replace_by_triggers", "delete_because_no_resource_config",
    "delete_because_wrong_repetition", "delete_because_count_index",
    "delete_because_each_key", "delete_because_no_module", "delete_because_no_move_target",
})
MAX_PLAN_BYTES = 32 * 1024 * 1024

ACTIONS = {
    ("no-op",): "no-op",
    ("create",): "create",
    ("read",): "read",
    ("update",): "update",
    ("delete",): "delete",
    ("delete", "create"): "replace-delete-first",
    ("create", "delete"): "replace-create-first",
    ("forget",): "forget",
    ("create", "forget"): "create-then-forget",
    # OpenTofu writes this one for a resource that must not be destroyed.
    ("forget", "create"): "forget-then-create",
}


DESTRUCTIVE = frozenset({"delete", "replace-delete-first", "replace-create-first"})
# The resource exists afterwards, so its new settings matter.
KEPT = frozenset({"create", "update", "replace-delete-first", "replace-create-first",
                  "create-then-forget", "forget-then-create"})


class PlanError(Exception):
    """An invalid or unsupported plan; messages must not contain input values."""


@dataclass(frozen=True, slots=True)
class Change:
    index: int
    address: str
    operation: str
    unknown_values: bool
    moved: bool
    mode: str
    deposed: bool = False
    tags_only: bool = False
    action_reason: str | None = None
    replacement_attributes: tuple[str, ...] = ()
    # Settings that the change weakens, as fixed sentences without values.
    weakened: tuple[Signal, ...] = ()
    # Where the resource was before a move; existing dependents may still record it.
    previous_address: str | None = None
    # Its type, or the azurerm equivalent of a resource of azapi.
    kind: str = ""
    # Its identifier in Azure, in lower case. Kept only to compare it with an inventory.
    cloud_id: str | None = None


@dataclass(frozen=True, slots=True)
class Plan:
    changes: tuple[Change, ...]
    complete: bool | None
    errored: bool
    unsupported: bool
    dependency_graph: DependencyGraph | None = None
    timestamp: str | None = None
    # Whether completeness was assumed, because OpenTofu does not record it.
    assumed_complete: bool = False


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise PlanError("Duplicate JSON property.")
        result[key] = value
    return result


def _reject_constant(value: str) -> object:
    raise PlanError("Non-standard JSON numeric constant.")


def _has_unknown(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, dict):
        return any(_has_unknown(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_unknown(v) for v in value)
    raise PlanError("Invalid unknown-value mask.")


def _replacement_attributes(paths: object) -> tuple[str, ...]:
    """Keep only root attribute names; deeper steps can be keys or values from the plan."""
    if not isinstance(paths, list):
        return ()
    return tuple(sorted({
        path[0] for path in paths
        if isinstance(path, list) and path and isinstance(path[0], str)
        and re.fullmatch(r"[a-z][a-z0-9_]{0,99}", path[0])
    }))


def _tags_only(change: dict[str, object], kind: str) -> bool:
    """Compare attributes without retaining them; only this boolean leaves the parser."""
    before, after = change.get("before"), change.get("after")
    unknown = change.get("after_unknown", {})
    if not (isinstance(before, dict) and isinstance(after, dict) and isinstance(unknown, dict)):
        return False
    changed = {
        name for name in before.keys() | after.keys() if before.get(name) != after.get(name)
    } | {name for name, mask in unknown.items() if _has_unknown(mask)}
    return bool(changed) and changed <= (
        TEXT_ATTRIBUTES if kind.startswith(("azurerm_", "azuread_"))
        else TAG_ATTRIBUTES)


def kind_of(change: Change) -> str:
    return change.kind or resource_type(change.address)


def _cloud_id(change: dict[str, object]) -> str | None:
    before = change.get("before")
    value = before.get("id") if isinstance(before, dict) else None
    return value.lower() if isinstance(value, str) and value.startswith("/") else None


def _valid_address(value: object) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= 4096
        and value.isprintable()
        and bool(value.strip())
    )


def parse_plan(
    raw: object, *, include_dependencies: bool = False, opentofu: bool = False,
    include_cloud_ids: bool = False, graph_file: TerraformGraph | None = None,
) -> Plan:
    if not isinstance(raw, dict):
        raise PlanError("Expected a JSON plan object.")
    version = raw.get("format_version")
    if not isinstance(version, str) or not re.fullmatch(r"1\.[0-9]+", version):
        raise PlanError("Unsupported or missing Terraform JSON format version.")
    # A state document also has format_version; do not treat it as an empty plan.
    if "planned_values" not in raw and "resource_changes" not in raw:
        raise PlanError("Input is not a supported Terraform plan.")
    complete = raw.get("complete")
    errored = raw.get("errored", False)
    if (complete is not None and not isinstance(complete, bool)) or not isinstance(
        errored, bool
    ):
        raise PlanError("Invalid plan status fields.")
    # Any plan that states its own completeness is believed.
    assumed = opentofu and complete is None
    if assumed:
        complete = True
    entries = raw.get("resource_changes", [])
    if not isinstance(entries, list):
        raise PlanError("Invalid resource_changes.")
    changes: list[Change] = []
    unsupported = "resource_changes" not in raw
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict) or not _valid_address(entry.get("address")):
            raise PlanError("Invalid resource change address.")
        address = entry["address"]
        mode = entry.get("mode")
        if mode not in ("managed", "data"):
            mode = "unsupported"
            unsupported = True
        change = entry.get("change")
        if not isinstance(change, dict):
            raise PlanError("Resource change has no change object.")
        actions = change.get("actions")
        if not isinstance(actions, list) or not actions or not all(
            isinstance(action, str) for action in actions
        ):
            raise PlanError("Invalid resource change actions.")
        operation = ACTIONS.get(tuple(actions), "unsupported")
        if operation == "unsupported":
            unsupported = True
        if "previous_address" in entry and not _valid_address(entry["previous_address"]):
            raise PlanError("Invalid previous resource address.")
        reading = azapi.read(resource_type(address), change, operation)
        signals: tuple[Signal, ...] = ()
        if mode == "managed":
            signals = reading.signals
            if operation in KEPT:
                signals = tuple(dict.fromkeys(
                    (*signals, *weakened(reading.settings_of, reading.change))))
        reason = entry.get("action_reason")
        unknown = _has_unknown(change["after_unknown"]) if "after_unknown" in change else False
        changes.append(
            Change(
                index, address, operation, unknown, "previous_address" in entry, mode,
                "deposed" in entry,
                operation == "update" and _tags_only(change, resource_type(address)),
                reason if isinstance(reason, str) and reason in ACTION_REASONS else None,
                _replacement_attributes(change.get("replace_paths")),
                signals,
                entry.get("previous_address"),
                reading.kind,
                _cloud_id(change) if include_cloud_ids else None,
            )
        )
    # Deferred work may not appear in the planned changes. Never pass a strict gate.
    if raw.get("deferred_changes"):
        unsupported = True
    normalized = tuple(changes)
    graph = build_graph(raw, normalized, graph_file) if include_dependencies else None
    timestamp = raw.get("timestamp")
    return Plan(normalized, complete, errored, unsupported, graph,
                timestamp if isinstance(timestamp, str) and len(timestamp) <= 40 else None,
                assumed)


def load_plan(
    path: Path, *, include_dependencies: bool = False, opentofu: bool = False,
    include_cloud_ids: bool = False, graph_file: TerraformGraph | None = None,
) -> Plan:
    try:
        with path.open("rb") as source:
            raw = source.read(MAX_PLAN_BYTES + 1)
        if len(raw) > MAX_PLAN_BYTES:
            raise PlanError("Plan exceeds the supported file size.")
        data = json.loads(
            raw,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
        return parse_plan(data, include_dependencies=include_dependencies, opentofu=opentofu,
                          include_cloud_ids=include_cloud_ids, graph_file=graph_file)
    except (OSError, UnicodeError, ValueError, RecursionError):
        # Never print original exceptions: they can expose paths or plan content.
        raise PlanError("Unable to read or parse the plan.") from None
