"""Check that every type and attribute named by a rule exists in the provider.

Usage: check_provider_schema.py SCHEMA, the output of `terraform providers schema -json`.
"""

import json
import sys
from collections.abc import Iterator
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from andesops.review import reach  # noqa: E402
from andesops.rules import entra  # noqa: E402
from andesops.rules.azure import (  # noqa: E402
    capacity,
    exposure,
    protection,
    resource_types,
    settings,
)

CONDITIONAL_ACCESS = "azuread_conditional_access_policy"
ENTRA_PATHS = [
    *((CONDITIONAL_ACCESS, f"conditions.{path}") for path in (
        *entra._EXCLUDED, *entra._INCLUDED, *entra._CONDITIONS)),
    *((CONDITIONAL_ACCESS, path) for path in (
        *entra._CONTROLS, "state", "grant_controls.operator")),
    *((CONDITIONAL_ACCESS, f"session_controls.{path}") for path in (
        "sign_in_frequency", "sign_in_frequency_interval", "sign_in_frequency_period",
        "application_enforced_restrictions_enabled", "disable_resilience_defaults",
        "persistent_browser_mode")),
    *(("azuread_application", path) for path in entra._REDIRECTS[:3]),
    ("azuread_application_redirect_uris", "redirect_uris"),
    ("azuread_named_location", "ip.trusted"), ("azuread_named_location", "ip.ip_ranges"),
    ("azuread_authentication_strength_policy", "allowed_combinations"),
    ("azuread_directory_role_assignment", "role_id"),
    ("azuread_directory_role_assignment", "directory_scope_id"),
    ("azuread_directory_role_assignment", "app_scope_id"),
    ("azuread_directory_role_eligibility_schedule_request", "role_definition_id"),
    ("azuread_directory_role_eligibility_schedule_request", "directory_scope_id"),
    ("azuread_directory_role_member", "role_object_id"),
    ("azuread_administrative_unit_role_member", "role_object_id"),
    ("azuread_custom_directory_role", "permissions.allowed_resource_actions"),
    ("azuread_app_role_assignment", "app_role_id"),
    ("azuread_service_principal_delegated_permission_grant", "claim_values"),
    ("azuread_service_principal_delegated_permission_grant", "user_object_id"),
    ("azuread_group", "members"), ("azuread_group", "owners"),
    ("azuread_group", "dynamic_membership.rule"),
    ("azuread_application", "owners"), ("azuread_service_principal", "owners"),
]


def inside(kind: object, parts: list[str]) -> bool:
    """Follow a path in the type of an attribute, such as a list of objects."""
    while isinstance(kind, list) and kind[0] in ("list", "set"):
        kind = kind[1]
    if not parts:
        return True
    return (isinstance(kind, list) and kind[0] == "object" and parts[0] in kind[1]
            and inside(kind[1][parts[0]], parts[1:]))


def exists(block: dict, path: str) -> bool:
    name, *rest = path.split(".")
    if name in block.get("attributes", {}):
        return inside(block["attributes"][name].get("type"), rest)
    nested = block.get("block_types", {}).get(name)
    return nested is not None and (not rest or exists(nested["block"], ".".join(rest)))


def named() -> Iterator[tuple[str, str | None]]:
    """Every type that a rule uses, with its attribute if there is one."""
    for item in (*settings.SETTINGS, *protection.SETTINGS, *protection.COMPARISONS,
                 *capacity.COMPARISONS, *entra.SETTINGS, *entra.COMPARISONS):
        for kind in item.kinds:
            yield kind, item.path
            if getattr(item, "same", ""):
                yield kind, item.same
    yield from capacity.RESTARTED.items()
    yield from resource_types.DEFAULT_ACTIONS.items()
    yield from resource_types.ALLOWED_ADDRESSES.items()
    yield from ENTRA_PATHS
    for kind, blocks in exposure.COLLECTIONS.items():
        for block in blocks:
            yield kind, f"{block}.rule.source_addresses" if block else "rule.source_addresses"
    for module in (resource_types, entra):
        for name, value in vars(module).items():
            if name.isupper() and isinstance(value, frozenset):
                yield from ((kind, None) for kind in value if kind.startswith("azur"))
    for table in (reach.PARTS, reach.JOINS, reach.MEMBERS):
        for kind, targets in table.items():
            yield from ((name, None) for name in (kind, *targets))


def main() -> int:
    schema = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["provider_schemas"]
    known = {kind: item["block"] for provider in schema.values()
             for kind, item in provider.get("resource_schemas", {}).items()}
    checked = sorted(set(named()), key=str)
    missing = [f"{kind}.{path or ''}" for kind, path in checked
               if kind not in known or (path and not exists(known[kind], path))]
    reviewed = {line for line in (Path(__file__).parents[1] / "tests" / "fixtures"
                                  / "azuread-types.txt").read_text(encoding="utf-8").split()}
    missing += [f"{kind} was not reviewed" for kind in known
                if kind.startswith("azuread_") and kind not in reviewed]
    print(f"{len(checked)} types and attributes checked, {len(missing)} missing.")
    print("\n".join(missing))
    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main())
