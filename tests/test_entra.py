import copy
import json
import random
import unittest
from pathlib import Path

from andesops.analysis import analyze
from andesops.rules import entra
from andesops.rules.checks import weakened
from andesops.terraform.plan import parse_plan

TYPES = set((Path(__file__).parent / "fixtures" / "azuread-types.txt").read_text(encoding="utf-8").split())
GLOBAL = "62e90394-69f5-4237-9190-012177145e10"
SECURITY = "194ae4cb-b126-40b2-bd5b-6091b380977d"
POLICY = "conditional_access_policy"


def found(kind, before, after, unknown=None):
    return [(s.rule_id[-3:], s.attention) for s in weakened(f"azuread_{kind}", {
        "before": before, "after": after, "after_unknown": unknown or {}})]


def policy(state="enabled", session=None, controls=("mfa",), operator="OR", strength=None,
           users=None, applications=None, **conditions):
    return {
        "state": state,
        "conditions": [{
            "client_app_types": ["all"],
            "users": [{"included_users": ["All"], "excluded_users": ["emergency"]}
                      | (users or {})],
            "applications": [{"included_applications": ["All"]} | (applications or {})],
        } | conditions],
        "grant_controls": [{"operator": operator, "built_in_controls": list(controls),
                            "authentication_strength_policy_id": strength}],
        "session_controls": [session] if session else [],
    }


def scan(changes, links=()):
    raw = {"format_version": "1.2", "complete": True, "resource_changes": [
        {"address": address, "mode": "managed", "change": {"actions": action.split("+")}}
        for address, action in changes.items()],
        "configuration": {"root_module": {"resources": [
            {"address": address, "mode": "managed", "type": address.split(".")[0],
             "name": address.split(".")[1], "expressions": {
                 "x": {"references": [b for a, b in links if a == address]}}}
            for address in changes]}}}
    report = analyze(parse_plan(raw, include_dependencies=True), include_risk=True,
                     include_addresses=True)
    return {item["address"].removeprefix("azuread_"): (item["attention"], sorted({
        signal["rule_id"][-3:] for signal in item["signals"] if "ENTRA" in signal["rule_id"]}))
        for item in report["risk_assessment"]["changes"]}


class TypeTests(unittest.TestCase):
    ROLES = (entra.IDENTITIES, entra.CREDENTIALS, entra.ACCESS, entra.SIGN_IN, entra.PROTECTION)

    def test_every_type_was_reviewed_once(self):
        used = set().union(*self.ROLES)
        self.assertEqual(sum(map(len, self.ROLES)), len(used))
        self.assertEqual(used - TYPES, set())
        self.assertEqual({name.removeprefix("azuread_") for name in TYPES - used}, {
            "access_package_catalog", "administrative_unit", "user_flow_attribute",
            "synchronization_job_provision_on_demand"})
        settings = {kind for item in (*entra.SETTINGS, *entra.COMPARISONS) for kind in item.kinds}
        self.assertEqual(settings - TYPES, set())

    def test_deleting_each_type(self):
        for types, rule, attention in (
            (entra.IDENTITIES - {"azuread_user"}, "005", "high"), ({"azuread_user"}, "005", "medium"),
            (entra.CREDENTIALS, "005", "medium"), (entra.SIGN_IN, "005", "medium"),
            (entra.ACCESS, "006", "medium"), (entra.PROTECTION, "003", "high"),
        ):
            for kind in types:
                for action in ("delete", "delete+create"):
                    with self.subTest(kind=kind, action=action):
                        self.assertEqual(list(scan({f"{kind}.a": action}).values()),
                                         [(attention, [rule])])

    def test_access_to_something_that_exists(self):
        link = [("azuread_group_member.m", "azuread_group.g")]
        found = scan({"azuread_group_member.m": "create", "azuread_group.g": "no-op"}, link)
        self.assertEqual(found, {"group_member.m": ("medium", ["006"])})
        found = scan({"azuread_group_member.m": "create", "azuread_group.g": "create"}, link)
        self.assertEqual(found["group_member.m"], ("low", []))
        found = scan({"azuread_group_member.m": "delete", "azuread_group.g": "delete"}, link)
        self.assertEqual(found["group_member.m"], ("medium", []))
        self.assertEqual(scan({"azuread_application.a": "create"})["application.a"], ("low", []))

    def test_forgetting_is_not_deleting(self):
        self.assertEqual(scan({"azuread_application.a": "forget"}),
                         {"application.a": ("medium", [])})


class AccessTests(unittest.TestCase):
    def test_directory_roles(self):
        for kind, path in (("directory_role_assignment", "role_id"),
                           ("directory_role_eligibility_schedule_request", "role_definition_id")):
            for role, scope, expected in (
                (GLOBAL, "/", [("001", "high")]), (GLOBAL.upper(), None, [("001", "high")]),
                (GLOBAL, "/administrativeUnits/x", [("001", "medium")]),
                (SECURITY, "/", [("001", "medium")]), ("unknown-role", "/", []),
            ):
                with self.subTest(kind=kind, role=role, scope=scope):
                    after = {path: role, "directory_scope_id": scope}
                    self.assertEqual(found(kind, None, after), expected)
                    self.assertEqual(found(kind, after, after), [])
            self.assertEqual(found(kind, None, {}, {path: True}), [("001", "medium")])
        self.assertEqual(found("directory_role_member", None, {"role_object_id": "x"}),
                         [("001", "medium")])

    def test_the_role_is_named(self):
        [signal] = weakened("azuread_directory_role_assignment",
                            {"before": None, "after": {"role_id": GLOBAL}})
        self.assertIn("Global Administrator", signal.reason)

    def test_permissions_of_applications(self):
        for table, attention in ((entra.ESCALATES, "high"), (entra.BROAD, "medium")):
            for role, name in table.items():
                with self.subTest(name=name):
                    self.assertEqual(found("app_role_assignment", None, {"app_role_id": role}),
                                     [("002", attention)])
        self.assertEqual(found("app_role_assignment", None, {"app_role_id": "other"}), [])
        grant = "service_principal_delegated_permission_grant"
        self.assertEqual(found(grant, None, {"claim_values": ["openid", "User.Read"]}), [])
        self.assertEqual(found(grant, None, {"claim_values": ["Mail.Send", "openid"]}),
                         [("002", "medium")])
        self.assertEqual(found(grant, {"claim_values": ["Mail.Send"]},
                               {"claim_values": ["Mail.Send", "openid"]}), [])

    def test_members_and_owners(self):
        for before, after, expected in (
            ({"members": ["a"]}, {"members": ["a", "b"]}, 1),
            ({"members": ["a", "b"]}, {"members": ["b"]}, 1),
            ({"owners": ["a"]}, {"owners": ["a", "b"]}, 1),
            ({"owners": ["a", "b"]}, {"owners": ["a"]}, 0),
            ({"members": ["a", "b"]}, {"members": ["b", "a"]}, 0),
            ({"dynamic_membership": [{"rule": "x"}]}, {"dynamic_membership": [{"rule": "y"}]}, 1),
        ):
            with self.subTest(before=before, after=after):
                self.assertEqual(found("group", before, after), [("006", "medium")] * expected)
        self.assertEqual(found("group", None, {"members": ["a"], "owners": ["b"]}), [])

    def test_applications(self):
        for kind, before, after, expected in (
            ("application", {"sign_in_audience": "AzureADMyOrg"},
             {"sign_in_audience": "AzureADMultipleOrgs"}, "007"),
            ("application", {"sign_in_audience": "AzureADMultipleOrgs"},
             {"sign_in_audience": "AzureADMyOrg"}, None),
            ("group", {"visibility": "Private"}, {"visibility": "Public"}, "007"),
            ("service_principal", {"app_role_assignment_required": True},
             {"app_role_assignment_required": False}, "007"),
            ("application", {"web": [{"redirect_uris": []}]},
             {"web": [{"redirect_uris": ["http://example.com/"]}]}, "007"),
            ("application", {"web": [{"redirect_uris": []}]},
             {"web": [{"redirect_uris": ["http://localhost.evil.com/"]}]}, "007"),
            ("application", {"web": [{"redirect_uris": []}]}, {"web": [{"redirect_uris": [
                "https://example.com/", "http://localhost:8080/", "urn:ietf:wg:oauth:2.0:oob"]}]},
             None),
        ):
            with self.subTest(kind=kind, after=after):
                self.assertEqual(found(kind, before, after),
                                 [(expected, "medium")] if expected else [])
        self.assertEqual(found("service_principal", {"account_enabled": True},
                               {"account_enabled": False}), [("005", "high")])


class SignInPolicyTests(unittest.TestCase):
    def check(self, before, after, expected):
        self.assertEqual(found(POLICY, before, after), expected)

    def test_enforcement(self):
        for state in ("disabled", "enabledForReportingButNotEnforced"):
            self.check(policy(), policy(state), [("003", "high")])
            self.check(policy(state), policy("disabled"), [])
            self.check(policy(state), policy(), [])

    def test_controls(self):
        high = [("003", "high")]
        for before, after, expected in (
            (policy(), policy(controls=()), high), (policy(controls=("block",)), policy(), high),
            (policy(controls=("mfa", "compliantDevice"), operator="AND"), policy(), high),
            (policy(controls=("mfa", "compliantDevice"), operator="AND"),
             policy(controls=("mfa", "compliantDevice")), high),
            (policy(), policy(controls=("mfa", "compliantDevice")), high),
            (policy(controls=("mfa", "compliantDevice")), policy(), []),
            (policy(), policy(controls=("mfa", "compliantDevice"), operator="AND"), []),
            (policy(), policy(controls=(), strength="/policies/x"), []),
            (policy(controls=(), strength="/policies/x"), policy(), high),
        ):
            with self.subTest(before=before["grant_controls"], after=after["grant_controls"]):
                self.check(before, after, expected)

    def test_who_and_where(self):
        less = [("003", "medium")]
        for before, after, expected in (
            (policy(), policy(users={"excluded_users": ["emergency", "b"]}), less),
            (policy(users={"excluded_users": ["emergency", "b"]}), policy(), []),
            (policy(), policy(users={"included_users": ["a"]}), less),
            (policy(users={"included_users": ["a"]}), policy(), []),
            (policy(users={"included_users": [], "included_groups": ["a", "b"]}),
             policy(users={"included_users": [], "included_groups": ["a"]}), less),
            (policy(users={"included_users": [], "included_groups": ["a"]}), policy(), []),
            (policy(), policy(applications={"included_applications": ["Office365"]}), less),
            (policy(), policy(locations=[{"included_locations": ["x"]}]), less),
            (policy(), policy(locations=[{"included_locations": ["All"]}]), []),
            (policy(locations=[{"included_locations": ["x"]}]), policy(), []),
            (policy(), policy(locations=[{"included_locations": ["All"],
                                          "excluded_locations": ["AllTrusted"]}]), less),
            (policy(), policy(sign_in_risk_levels=["high"]), less),
            (policy(sign_in_risk_levels=["high", "medium"]),
             policy(sign_in_risk_levels=["high"]), less),
            (policy(sign_in_risk_levels=["high"]), policy(), []),
        ):
            with self.subTest(before=before["conditions"], after=after["conditions"]):
                self.check(before, after, expected)

    def test_sessions(self):
        def hours(amount, period="hours"):
            return policy(session={"sign_in_frequency": amount,
                                   "sign_in_frequency_period": period})
        always = policy(session={"sign_in_frequency_interval": "everyTime"})
        for before, after, weaker in (
            (hours(4), hours(8), True), (hours(8), hours(4), False), (hours(23), hours(1, "days"), 1),
            (hours(4), policy(), True), (policy(), hours(4), False), (always, hours(1), True),
            (hours(1), always, False),
            (policy(session={"persistent_browser_mode": "never"}), policy(), True),
        ):
            with self.subTest(before=before["session_controls"], after=after["session_controls"]):
                self.check(before, after, [("003", "medium")] if weaker else [])

    def test_locking_everyone_out(self):
        nobody = {"excluded_users": []}
        lock = policy(controls=("block",), users=nobody)
        self.check(None, lock, [("004", "high")])
        self.check(lock, lock, [])
        for name, expected in (("insider_risk_levels", [("004", "high")]),
                               ("sign_in_risk_levels", [])):
            self.assertEqual(found(POLICY, None, lock, {"conditions": [{name: True}]}), expected)
        for safe in (
            policy(controls=("block",)), policy("disabled", controls=("block",), users=nobody),
            policy(users=nobody),
            # Blocking old protocols, risky sign-ins or some countries is a good practice.
            policy(controls=("block",), users=nobody, client_app_types=["other"]),
            policy(controls=("block",), users=nobody, sign_in_risk_levels=["high"]),
            policy(controls=("block",), users=nobody, locations=[{"included_locations": ["x"]}]),
        ):
            self.check(None, safe, [])

    def test_unknown_values(self):
        for name in ("state", "conditions", "grant_controls"):
            self.assertEqual(found(POLICY, policy(), policy(), {name: True}), [("003", "medium")])
        self.assertEqual(found(POLICY, policy(), policy(), {"id": True}), [])

    def test_trusted_networks_and_methods(self):
        def place(*ranges, trusted=True):
            return {"ip": [{"ip_ranges": list(ranges), "trusted": trusted}]}
        for before, after, weaker in (
            (place("203.0.113.0/24"), place("203.0.113.0/24", "198.51.100.0/24"), True),
            (place("203.0.113.0/24"), place("203.0.113.0/25"), False),
            (place("203.0.113.0/24", trusted=False), place("203.0.113.0/24"), True),
            (None, place("203.0.113.0/24"), True),
            (None, place("203.0.113.0/24", trusted=False), False),
        ):
            with self.subTest(before=before, after=after):
                self.assertEqual(found("named_location", before, after),
                                 [("003", "medium")] * weaker)
        kind = "authentication_strength_policy"
        self.assertEqual(found(kind, {"allowed_combinations": ["fido2"]},
                               {"allowed_combinations": ["fido2", "sms"]}), [("003", "medium")])

    def test_random_policies(self):
        """The same policy is never reported, junk never fails, and no value leaves."""
        chance = random.Random(7)
        junk = [None, True, 0, -1, "", "ZZLEAK", [], {}, ["ZZLEAK"], [{"ZZLEAK": 1}], [[{}]]]

        def change(value):
            if isinstance(value, (dict, list)) and value and chance.random() < 0.8:
                key = chance.choice(list(value) if isinstance(value, dict)
                                    else range(len(value)))
                value[key] = change(value[key])
                return value
            return copy.deepcopy(chance.choice(junk))

        for _ in range(3000):
            kind = f"azuread_{chance.choice([POLICY, 'named_location', 'group', 'application'])}"
            one = change(policy(session={"sign_in_frequency": 4}) | {
                "ip": [{"trusted": True, "ip_ranges": ["203.0.113.0/24"]}], "members": ["a"],
                "web": [{"redirect_uris": ["http://localhost"]}]})
            two = change(copy.deepcopy(one))
            self.assertNotIn("ZZLEAK", json.dumps([
                signal.reason for signal in weakened(kind, {"before": one, "after": two})]))
            self.assertEqual(weakened(kind, {"before": two, "after": two}), ())


class SettingTests(unittest.TestCase):
    def test_every_setting(self):
        for item in entra.SETTINGS:
            weak = item.weak is entra.is_true

            def nest(value, path=item.path):
                for number, name in enumerate(reversed(path.split("."))):
                    value = {name: value if number == 0 else [value]}
                return value
            for kind in item.kinds:
                with self.subTest(kind=kind, path=item.path):
                    name, expected = kind.removeprefix("azuread_"), (item.rule_id[-3:],
                                                                      item.attention)
                    self.assertEqual(found(name, nest(not weak), nest(weak)), [expected])
                    self.assertEqual(found(name, nest(weak), nest(not weak)), [])
                    self.assertEqual(found(name, nest(weak), nest(weak)), [])


if __name__ == "__main__":
    unittest.main()
