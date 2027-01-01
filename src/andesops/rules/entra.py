"""Microsoft Entra ID, formerly Azure AD: who can sign in, and what they can control.

The identifiers of the roles and permissions are public and the same in every tenant. They
come from the Microsoft reference, and the attributes from azuread 3.10.0.
"""

from collections.abc import Iterator
from typing import Any

from andesops.rules.addresses import covers
from andesops.rules.evidence import (
    Comparison,
    Resource,
    Setting,
    Signal,
    by_kind,
    compare,
    compared_by_kind,
    is_false,
    is_true,
    is_unknown,
    less,
    level,
    number,
    strings,
    unclear,
    values,
    weak_settings,
)


def _types(text: str) -> frozenset[str]:
    return frozenset(f"azuread_{name}" for name in text.split())


def _named(text: str) -> dict[str, str]:
    return dict(line.split(" ", 1) for line in text.strip().splitlines())


# What signs in, or decides what others can reach. Deleting it stops everything that uses it.
IDENTITIES = _types("""
application application_from_template application_registration group group_without_members
service_principal user
""")

# They prove who an application is.
CREDENTIALS = _types("""
application_certificate application_federated_identity_credential
application_flexible_federated_identity_credential application_password
service_principal_certificate service_principal_password
service_principal_token_signing_certificate synchronization_secret
""")

# They give a person or an application access to something.
ACCESS = _types("""
access_package access_package_assignment_policy access_package_catalog_role_assignment
access_package_resource_catalog_association access_package_resource_package_association
administrative_unit_member administrative_unit_role_member app_role_assignment
application_api_access application_known_clients application_owner application_pre_authorized
custom_directory_role directory_role directory_role_assignment
directory_role_eligibility_schedule_request directory_role_member group_license group_member
invitation privileged_access_group_assignment_schedule
privileged_access_group_eligibility_schedule service_principal_delegated_permission_grant
user_license
""")

# They define how people and applications sign in.
SIGN_IN = _types("""
application_app_role application_fallback_public_client application_identifier_uri
application_optional_claims application_permission_scope application_redirect_uris
claims_mapping_policy service_principal_claims_mapping_policy_assignment synchronization_job
""")

# They restrict who can sign in, from where and how.
PROTECTION = _types("""
authentication_strength_policy authentication_strength_policy_fido2_combination_configuration
authentication_strength_policy_x509_combination_configuration conditional_access_policy
group_role_management_policy named_location
""")

# Roles that can give any other role, or enter with the account of any administrator.
FULL_CONTROL = _named("""
62e90394-69f5-4237-9190-012177145e10 Global Administrator
e00e864a-17c5-4a4b-9c06-f5b95a8d5bd8 Partner Tier2 Support
7be44c8a-adaf-4e2a-84d6-ab2649e08a13 Privileged Authentication Administrator
e8611ab8-c189-46e8-94e1-60213ab1f814 Privileged Role Administrator
""")

# The other roles that Microsoft marks as privileged.
PRIVILEGED = _named("""
db506228-d27e-4b7d-95e5-295956d6615f Agent ID Administrator
d2562ede-74db-457e-a7b6-544e236ebb61 AI Administrator
1fe13547-53f6-408d-ac04-7f8eed167b38 AI Reader
9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3 Application Administrator
cf1c38e5-3621-4004-a7cb-879624dced7c Application Developer
ecb2c6bf-0ab6-418e-bd87-7986f8d63bbe Attribute Provisioning Administrator
422218e4-db15-4ef9-bbe0-8afb41546d79 Attribute Provisioning Reader
c4e39bd9-1100-46d3-8c65-fb160da0071f Authentication Administrator
25a516ed-2fa0-40ea-a2d0-12923a21473a Authentication Extensibility Administrator
0b00bede-4072-4d22-b441-e7df02a1ef63 Authentication Extensibility Password Administrator
aaf43236-0c0d-4d5f-883a-6955382ac081 B2C IEF Keyset Administrator
158c047a-c907-4556-b7ef-446551a6b5f7 Cloud Application Administrator
7698a772-787b-4ac8-901f-60d6b08affd2 Cloud Device Administrator
b1be1c3e-b65d-4f19-8427-f6fa0d97feb9 Conditional Access Administrator
9360feb5-f418-4baa-8175-e2a00bac4301 Directory Writers
8329153b-31d0-4727-b945-745eb3bc5f31 Domain Name Administrator
58f930cc-fcf4-4152-852c-1d7dbf502139 Entra SOC Identity Responder
be2f45a1-457d-42af-a067-6ec1fa63bc45 External Identity Provider Administrator
f2ef992c-3afb-46b9-b7cf-a126ee74c451 Global Reader
729827e3-9c14-49f7-bb1b-9608f156bbb8 Helpdesk Administrator
8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2 Hybrid Identity Administrator
45d8d3c5-c802-45c6-b32a-1d70b5e1e86e Identity Governance Administrator
3a2c62db-5318-420d-8d74-23affee5d9d5 Intune Administrator
59d46f88-662b-457b-bceb-5c3809e5908f Lifecycle Workflows Administrator
4ba39ca4-527c-499a-b93d-d9b492c50246 Partner Tier1 Support
966707d0-3269-4727-9be2-8c3a10f19b9d Password Administrator
194ae4cb-b126-40b2-bd5b-6091b380977d Security Administrator
5f2222b1-57c3-48ba-8ad5-d4759f1fde6f Security Operator
5d6b6bb7-de71-4623-b4af-96380a352509 Security Reader
1981f584-96e9-4a6f-95b0-f522373f8fae Tenant Governance Administrator
fe930be7-5e62-47db-91af-98c3a49a38b1 User Administrator
""")

# Microsoft Graph permissions for applications. With the first ones an application can give
# itself or others any permission; the rest read or change the data of the whole company.
ESCALATES = _named("""
9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8 RoleManagement.ReadWrite.Directory
06b708a9-e830-4db3-a914-8e69da51d44f AppRoleAssignment.ReadWrite.All
1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9 Application.ReadWrite.All
dd199f4a-f148-40a4-a2ec-f0069cc799ec RoleAssignmentSchedule.ReadWrite.Directory
fee28b28-e1f3-4841-818e-2704dc62245f RoleEligibilitySchedule.ReadWrite.Directory
50483e42-d915-4231-9639-7fdb7fd190e5 UserAuthenticationMethod.ReadWrite.All
""")
BROAD = _named("""
19dbc75e-c2e2-444c-a770-ec69d8559fc7 Directory.ReadWrite.All
62a82d76-70ea-41e2-9197-370581804d09 Group.ReadWrite.All
dbaae8cf-10b5-4b86-a4a1-f871c94c6695 GroupMember.ReadWrite.All
741f803b-c850-494e-b5df-cde7c675a1ca User.ReadWrite.All
41202f2c-f7ab-45be-b001-85c9728b9d69 PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup
01c0a623-fc9b-48e9-b794-0756f8e8f067 Policy.ReadWrite.ConditionalAccess
e2a3a72e-5f79-4c64-b1b1-878b674786c9 Mail.ReadWrite
b633e1c5-b582-4048-a93e-9f11b44c7e96 Mail.Send
75359482-378d-4052-8f01-80520e7db3cd Files.ReadWrite.All
a82116e5-55eb-4c41-a434-62fe8a61c773 Sites.FullControl.All
9492366f-7969-46a4-8d15-ed1a20078fff Sites.ReadWrite.All
""")

_APPS = "application application_registration"
_OPENS = "Becomes available to more people or organizations than before."
_WEAKER = "Accepts a weaker way of signing in than before."
_RULES = "Privileged access to its group needs fewer checks than before."
_SETTINGS = (
    ("AO-ENTRA-005", "high", "Is disabled; the application can stop signing in.",
     "service_principal", "account_enabled", is_false),
    ("AO-ENTRA-005", "medium", "Is disabled; the person can no longer sign in.",
     "user", "account_enabled", is_false),
    ("AO-ENTRA-007", "medium", "Anyone in the organization can use it without being assigned.",
     "service_principal", "app_role_assignment_required", is_false),
    ("AO-ENTRA-007", "medium", _WEAKER, "application", "fallback_public_client_enabled", is_true),
    ("AO-ENTRA-007", "medium", _WEAKER, "application", "device_only_auth_enabled", is_true),
    ("AO-ENTRA-007", "medium", _WEAKER, "application_fallback_public_client", "enabled", is_true),
    ("AO-ENTRA-007", "medium", _WEAKER, "application",
     "web.implicit_grant.access_token_issuance_enabled", is_true),
    ("AO-ENTRA-007", "medium", _WEAKER, "application_registration",
     "implicit_access_token_issuance_enabled", is_true),
    ("AO-ENTRA-007", "medium", _WEAKER, "user", "disable_strong_password", is_true),
    *(("AO-ENTRA-003", "medium", _RULES, "group_role_management_policy", path, is_false)
      for path in ("activation_rules.require_approval",
                   "activation_rules.require_multifactor_authentication",
                   "active_assignment_rules.require_multifactor_authentication",
                   "active_assignment_rules.expiration_required",
                   "eligible_assignment_rules.expiration_required")),
    ("AO-ENTRA-007", "medium", "Gives access without an approval.",
     "access_package_assignment_policy", "approval_settings.approval_required", is_false),
    ("AO-ENTRA-007", "medium", "Stops reviewing who still needs the access.",
     "access_package_assignment_policy", "assignment_review_settings.enabled", is_false),
)
SETTINGS = tuple(Setting(rule, attention, reason, path, _types(names), weak)
                 for rule, attention, reason, names, path, weak in _SETTINGS)
COMPARISONS = (
    Comparison("AO-ENTRA-007", "medium", _OPENS, "sign_in_audience", _types(_APPS),
               less(level("azureadandpersonalmicrosoftaccount", "personalmicrosoftaccount",
                          "azureadmultipleorgs", "azureadmyorg")), "ignore"),
    Comparison("AO-ENTRA-007", "medium", _OPENS, "visibility",
               _types("group group_without_members"),
               less(level("public", "private", "hiddenmembership")), "ignore"),
)
_BY_KIND, _COMPARED = by_kind(SETTINGS), compared_by_kind(COMPARISONS)


def _found(value: dict[str, Any], path: str) -> set[str]:
    return {text.strip().lower() for text in strings(value, path)}


def _role(item: Resource) -> Iterator[Signal]:
    """Directory roles, assigned now or available on request."""
    member = _types("directory_role_member administrative_unit_role_member")
    path = {"azuread_directory_role_assignment": "role_id",
            "azuread_directory_role_eligibility_schedule_request": "role_definition_id",
            }.get(item.kind)
    what = "Which directory role it grants"
    if item.kind in member:
        # It points to the role inside this tenant, whose identifier says nothing.
        if item.new or is_unknown(item.unknown, "role_object_id"):
            yield unclear("AO-ENTRA-001", what)
        return
    if path is None:
        return
    if is_unknown(item.unknown, path):
        yield unclear("AO-ENTRA-001", what)
        return
    now = _found(item.after, path)
    if now == _found(item.before, path):
        return
    scopes = _found(item.after, "directory_scope_id") | _found(item.after, "app_scope_id")
    limited = bool(scopes) and "/" not in scopes
    for role in sorted(now):
        if name := FULL_CONTROL.get(role):
            yield Signal("medium" if limited else "high", "AO-ENTRA-001",
                         f"Grants {name}, which can take control of "
                         f"{'its scope' if limited else 'the whole directory'}.")
        elif name := PRIVILEGED.get(role):
            yield Signal("medium", "AO-ENTRA-001",
                         f"Grants {name}, a role that Microsoft marks as privileged.")


def _custom_role(item: Resource) -> Iterator[Signal]:
    if item.kind != "azuread_custom_directory_role":
        return
    path = "permissions.allowed_resource_actions"
    added = _found(item.after, path) - _found(item.before, path)
    if any(action.endswith("/credentials/update") for action in added):
        yield Signal("medium", "AO-ENTRA-001",
                     "Defines a role that can add credentials, and so sign in as an application.")


def _permission(item: Resource) -> Iterator[Signal]:
    if item.kind == "azuread_app_role_assignment":
        if is_unknown(item.unknown, "app_role_id"):
            yield unclear("AO-ENTRA-002", "Which permission it grants")
            return
        for role in sorted(_found(item.after, "app_role_id") - _found(item.before, "app_role_id")):
            if name := ESCALATES.get(role):
                yield Signal("high", "AO-ENTRA-002",
                             f"Grants {name}, which lets an application give itself any access.")
            elif name := BROAD.get(role):
                yield Signal("medium", "AO-ENTRA-002",
                             f"Grants {name}, which reaches the data of the whole organization.")
    elif item.kind == "azuread_service_principal_delegated_permission_grant":
        if is_unknown(item.unknown, "claim_values"):
            yield unclear("AO-ENTRA-002", "Which permissions it grants")
            return
        known = {name.lower(): name for table in (ESCALATES, BROAD) for name in table.values()}
        added = _found(item.after, "claim_values") - _found(item.before, "claim_values")
        names = [known[name] for name in sorted(added & known.keys())]
        everyone = not strings(item.after, "user_object_id") and not is_unknown(
            item.unknown, "user_object_id")
        if names:
            more = f" and {len(names) - 1} more" if len(names) > 1 else ""
            yield Signal("medium", "AO-ENTRA-002",
                         f"Lets an application use {names[0]}{more} in the name of "
                         f"{'every user' if everyone else 'a user'}.")


_EXCLUDED = (
    "users.excluded_users", "users.excluded_groups", "users.excluded_roles",
    "users.excluded_guests_or_external_users.guest_or_external_user_types",
    "applications.excluded_applications", "client_applications.excluded_service_principals",
    "locations.excluded_locations", "platforms.excluded_platforms",
)
# What the policy must include to apply. Nothing in the second group means everything.
_INCLUDED = (
    "users.included_users", "users.included_groups", "users.included_roles",
    "users.included_guests_or_external_users.guest_or_external_user_types",
    "applications.included_applications", "applications.included_user_actions",
    "client_applications.included_service_principals", "client_app_types",
)
_CONDITIONS = (
    "locations.included_locations", "platforms.included_platforms", "sign_in_risk_levels",
    "user_risk_levels", "service_principal_risk_levels", "insider_risk_levels",
    "authentication_flow_transfer_methods", "devices.filter.rule",
)
_STRENGTH = "grant_controls.authentication_strength_policy_id"
_CONTROLS = ("grant_controls.built_in_controls", _STRENGTH, "grant_controls.terms_of_use",
             "grant_controls.custom_authentication_factors")


def _applies_to_less(item: Resource) -> bool:
    for path in (f"conditions.{name}" for name in (*_INCLUDED, *_CONDITIONS)):
        before, after = _found(item.before, path), _found(item.after, path)
        if "all" in after or before == after:
            continue
        optional = path.removeprefix("conditions.") in _CONDITIONS
        if optional and (not after or not before):
            # Adding a condition where there was none narrows it, and removing it widens it.
            if after:
                return True
        elif before - after and (optional or "all" in before or not _wider(item)):
            return True
    return False


def _wider(item: Resource) -> bool:
    """Whether it now applies to every user and application, whatever it listed before."""
    return all("all" in _found(item.after, f"conditions.{path}") for path in (
        "users.included_users", "applications.included_applications"))


def _asks_for_less(item: Resource) -> bool:
    def controls(value: dict[str, Any]) -> set[str]:
        return {f"{path}:{text}" for path in _CONTROLS for text in _found(value, path)}

    before, after = controls(item.before), controls(item.after)
    if not before:
        return False
    if not after:
        return True
    any_was = "or" in _found(item.before, "grant_controls.operator") and len(before) > 1
    any_now = "or" in _found(item.after, "grant_controls.operator") and len(after) > 1
    if any_now:
        # One of them is enough, so each new option is another way in.
        return not any_was or bool(after - before)
    if any_was:
        return False
    # An authentication strength replaces the plain request for a second factor.
    lost = before - after
    if _found(item.after, _STRENGTH):
        lost -= {f"{_CONTROLS[0]}:mfa"} | {name for name in lost if name.startswith(_STRENGTH)}
    return bool(lost)


def _hours(value: dict[str, Any]) -> float | None:
    path = "session_controls.sign_in_frequency"
    if "everytime" in _found(value, f"{path}_interval"):
        return 0
    amount = number(next(iter(values(value, path)), None))
    if not amount:
        return None
    return amount * (24 if "days" in _found(value, f"{path}_period") else 1)


def _session_is_weaker(item: Resource) -> bool:
    before, after = _hours(item.before), _hours(item.after)
    if before is not None and (after is None or after > before):
        return True
    path = "session_controls."
    return any(True in values(item.before, path + name) and True not in values(
        item.after, path + name) for name in (
            "application_enforced_restrictions_enabled", "disable_resilience_defaults")) or (
        "never" in _found(item.before, f"{path}persistent_browser_mode")
        and "never" not in _found(item.after, f"{path}persistent_browser_mode"))


def _locks_everyone(value: dict[str, Any]) -> bool:
    """Blocks every user and application, without conditions or anybody left out."""
    def all_in(path: str, *names: str) -> bool:
        return bool(_found(value, f"conditions.{path}") & {"all", *names})

    return (_found(value, "state") == {"enabled"}
            and "block" in _found(value, "grant_controls.built_in_controls")
            and all_in("users.included_users") and all_in("applications.included_applications")
            and all_in("client_app_types", "browser")
            and not any(_found(value, f"conditions.{path}") for path in _EXCLUDED)
            and not any(_found(value, f"conditions.{path}") - {"all"} for path in _CONDITIONS))


def _conditional_access(item: Resource) -> Iterator[Signal]:
    if item.kind != "azuread_conditional_access_policy":
        return
    # The provider always reports the insider risk of a new policy as unknown.
    unknown = any(is_unknown(item.unknown, path) for path in (
        "state", "session_controls", "grant_controls.operator", *_CONTROLS,
        *(f"conditions.{name}" for name in (*_EXCLUDED, *_INCLUDED, *_CONDITIONS)
          if not (item.new and name == "insider_risk_levels"))))
    if _locks_everyone(item.after) and not _locks_everyone(item.before) and not unknown:
        yield Signal("high", "AO-ENTRA-004",
                     "Blocks every user and application, and leaves nobody out.")
    if item.new or _found(item.before, "state") != {"enabled"}:
        return
    if not is_unknown(item.unknown, "state") and _found(item.after, "state") != {"enabled"}:
        yield Signal("high", "AO-ENTRA-003", "Stops enforcing a sign-in policy.")
        return
    if unknown:
        yield unclear("AO-ENTRA-003", "Whether the sign-in policy protects less")
        return
    if _asks_for_less(item):
        yield Signal("high", "AO-ENTRA-003", "The sign-in policy asks for less than before.")
    if _applies_to_less(item) or any(
            _found(item.after, f"conditions.{path}") - _found(item.before, f"conditions.{path}")
            for path in _EXCLUDED):
        yield Signal("medium", "AO-ENTRA-003",
                     "The sign-in policy applies to fewer people, applications or places.")
    if _session_is_weaker(item):
        yield Signal("medium", "AO-ENTRA-003", "Sessions last longer or have fewer limits.")


def _trusted(item: Resource) -> Iterator[Signal]:
    """Sign-in policies often ask for less from a trusted location."""
    if item.kind == "azuread_named_location" and True in values(item.after, "ip.trusted"):
        if is_unknown(item.unknown, "ip.ip_ranges"):
            yield unclear("AO-ENTRA-003", "Which networks it trusts")
            return
        before = strings(item.before, "ip.ip_ranges") if True in values(
            item.before, "ip.trusted") else []
        if covers(before, strings(item.after, "ip.ip_ranges")) is not True:
            yield Signal("medium", "AO-ENTRA-003", "Trusts more networks than before.")
    elif item.kind == "azuread_authentication_strength_policy" and not item.new:
        path = "allowed_combinations"
        if is_unknown(item.unknown, path):
            yield unclear("AO-ENTRA-003", "Whether it accepts weaker methods")
        elif _found(item.after, path) - _found(item.before, path):
            yield Signal("medium", "AO-ENTRA-003", "Accepts more ways of signing in than before.")


_REDIRECTS = ("web.redirect_uris", "public_client.redirect_uris",
              "single_page_application.redirect_uris", "redirect_uris")


def _redirect(item: Resource) -> Iterator[Signal]:
    if item.kind not in _types("application application_redirect_uris"):
        return
    added = set().union(*(_found(item.after, path) - _found(item.before, path)
                          for path in _REDIRECTS))
    local = ("http://localhost", "http://127.0.0.1", "http://[::1]")
    if any("*" in address or (address.startswith("http://") and not any(
            address == host or address.startswith((f"{host}:", f"{host}/")) for host in local))
           for address in added):
        yield Signal("medium", "AO-ENTRA-007",
                     "Can send its sign-in codes to an address that is not safe.")


def _people(item: Resource) -> Iterator[Signal]:
    """Members and owners that are declared inside the resource."""
    if item.new or item.kind not in IDENTITIES:
        return
    for path, reason in (
        ("owners", "Adds an owner, who can change it and use its access."),
        ("members", "Changes who belongs to it, and so who gets its access."),
        ("dynamic_membership.rule", "Changes who belongs to it, and so who gets its access."),
    ):
        before, after = _found(item.before, path), _found(item.after, path)
        if is_unknown(item.unknown, path):
            if before:
                yield unclear("AO-ENTRA-006", "Who will be its members or owners")
        elif after - before or (path != "owners" and before - after):
            yield Signal("medium", "AO-ENTRA-006", reason)


_CHECKS = (_role, _custom_role, _permission, _conditional_access, _trusted, _redirect, _people)


def signals(item: Resource) -> Iterator[Signal]:
    """Signals for one resource that will exist afterwards."""
    yield from weak_settings(item, _BY_KIND)
    if not item.new:
        yield from compare(item, _COMPARED)
    for check in _CHECKS:
        yield from check(item)


def of_type(
    kind: str, operation: str, *, target_deleted: bool, target_new: bool,
) -> Iterator[Signal]:
    """What the operation means for this type, whatever its settings are."""
    deleted = operation == "delete"
    destructive = deleted or operation.startswith("replace")
    action = "deleted" if deleted else "replaced"
    if kind in IDENTITIES and destructive:
        yield Signal("medium" if kind == "azuread_user" else "high", "AO-ENTRA-005",
                     f"Is an identity or a group and will be {action}; its access is lost.")
    if target_deleted and destructive:
        return
    if kind in CREDENTIALS:
        if destructive:
            yield Signal("medium", "AO-ENTRA-005",
                         f"Lets an application sign in and will be {action}.")
        elif operation == "update" or not target_new:
            yield Signal("medium", "AO-ENTRA-006",
                         "Adds or changes a way to sign in as an application.")
    if kind in SIGN_IN and (destructive or operation == "update"):
        yield Signal("medium", "AO-ENTRA-005",
                     "Defines how people or applications sign in and will be "
                     f"{action if destructive else 'updated'}.")
    if kind in ACCESS and (destructive or operation == "update" or not target_new):
        yield Signal("medium", "AO-ENTRA-006",
                     f"Gives access and will be {action}." if destructive
                     else "Grants or changes access.")
    if kind in PROTECTION and destructive:
        yield Signal("high", "AO-ENTRA-003", f"Protects how people sign in and will be {action}.")
