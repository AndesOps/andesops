import json
import unittest
from pathlib import Path

from andesops.analysis import analyze
from andesops.review.risk import RECOMMENDATIONS
from andesops.rules import evidence
from andesops.rules.azure import protection, settings
from andesops.rules.azure.settings import SETTINGS
from andesops.rules.checks import weakened
from andesops.terraform.plan import load_plan, parse_plan

FIXTURES = Path(__file__).parent / "fixtures" / "azurerm"
# For each check: a weak value, a safe one, and whether an unset value is weak.
VALUES = {
    settings._public: (True, False, None), evidence.is_true: (True, False, False),
    evidence.is_false: (False, True, True), settings._old_tls: ("1.0", "1.2", None),
}
STRINGS = {
    "public_network_access": ("Enabled", "Disabled"),
    "internet_ingestion_access_type": ("Enabled", "SecuredByPerimeter"),
    "internet_query_access_type": ("Enabled", "Disabled"),
    "container_access_type": ("blob", "private"),
    "client_protocol": ("Plaintext", "Encrypted"),
    "ftps_state": ("AllAllowed", "FtpsOnly"),
    "protection_state": ("ProtectionStopped", "Protected"),
    "state": ("Disabled", "Enabled"), "policy_state": ("New", "Enabled"),
    "tier": ("Free", "Standard"), "ddos_protection_mode": ("Disabled", "Enabled"),
}


def nest(path, value):
    for number, name in enumerate(reversed(path.split("."))):
        value = {name: value if number == 0 else [value]}
    return value


def found(kind, before, after, unknown=None):
    signals = weakened(f"azurerm_{kind}", {
        "before": before, "after": after, "after_unknown": unknown or {}})
    return {(signal.rule_id[-3:], signal.attention) for signal in signals}


def rule(source="*", port="22", access="Allow", priority=100, **extra):
    return {"direction": "Inbound", "protocol": "Tcp", "access": access, "priority": priority,
            "source_address_prefix": source, "destination_port_range": port,
            "destination_address_prefix": "*", **extra}


class SettingTableTests(unittest.TestCase):
    def test_every_setting_in_every_type(self):
        for item in SETTINGS + protection.SETTINGS:
            weak, safe, unset = VALUES.get(item.weak, (None, None, None))
            if (leaf := item.path.split(".")[-1]) in STRINGS:
                (weak, safe), unset = STRINGS[leaf], None
            self.assertIsNotNone(weak, item.path)
            for kind in item.kinds:
                with self.subTest(kind=kind, path=item.path):
                    def reasons(before, after, unknown=None, kind=kind, path=item.path):
                        return [s for s in weakened(kind, {
                            "before": None if before is None else nest(path, before[0]),
                            "after": nest(path, after),
                            "after_unknown": nest(path, True) if unknown else {}})]
                    [signal] = reasons([safe], weak)
                    self.assertEqual((signal.rule_id, signal.attention, signal.reason),
                                     (item.rule_id, item.attention, item.reason))
                    self.assertEqual(reasons([weak], safe), [])
                    self.assertEqual(reasons([safe], safe), [])
                    self.assertEqual(reasons([weak], weak), [])
                    self.assertEqual(bool(reasons(None, weak)), item.new)
                    self.assertEqual(reasons(None, safe), [])
                    [unclear] = reasons([safe], None, unknown=True)
                    self.assertIn("cannot be determined", unclear.reason)
                    if unset is not False:
                        [signal] = reasons([safe], None)
                        self.assertEqual("cannot be determined" in signal.reason, unset is None)

    def test_a_value_missing_before_is_not_blamed_on_the_change(self):
        # Happens after a provider upgrade that adds an attribute.
        self.assertEqual(found("mssql_server", {"public_network_access_enabled": None},
                               {"public_network_access_enabled": True}), set())
        self.assertEqual(found("mssql_server", {}, {"public_network_access_enabled": True}), set())

    def test_public_access_behind_a_firewall_is_medium(self):
        def vault(public, action):
            return {"public_network_access_enabled": public,
                    "network_acls": [{"default_action": action}]}
        self.assertEqual(found("key_vault", vault(False, "Deny"), vault(True, "Deny")),
                         {("102", "medium")})
        self.assertEqual(found("key_vault", vault(False, "Allow"), vault(True, "Allow")),
                         {("102", "high")})
        # Its firewall has no effect while public access is closed.
        self.assertEqual(found("key_vault", vault(False, "Deny"), vault(False, "Allow")), set())


class NetworkTests(unittest.TestCase):
    def test_sources_and_ports_that_expose_management(self):
        for source in ("*", "Internet", "0.0.0.0/0", "::/0", "2000::/3", "0.0.0.0/1"):
            self.assertEqual(found("network_security_rule", None, rule(source)), {("101", "high")})
        for port in ("*", "22", "3389", "20-30", "0-65535"):
            self.assertEqual(found("network_security_rule", None, rule(port=port)),
                             {("101", "high")})
        halves = rule(None, source_address_prefixes=["0.0.0.0/1", "128.0.0.0/1"])
        self.assertEqual(found("network_security_rule", None, halves), {("101", "high")})

    def test_rules_that_do_not_expose_management(self):
        for safe in (rule("10.0.0.0/8"), rule("fc00::/7"), rule("VirtualNetwork"),
                     rule("203.0.113.4"), rule(port="443"), rule(port="3390-5000"),
                     rule(access="Deny"), rule() | {"direction": "Outbound"},
                     rule() | {"protocol": "Udp"}, rule(port="bad"), {}):
            self.assertEqual(found("network_security_rule", None, safe), set())
        self.assertEqual(found("network_security_rule", rule("*"), rule("Internet")), set())

    def test_priorities_inside_a_group(self):
        def group(*rules):
            return {"security_rule": list(rules)}
        deny = rule(access="Deny", priority=100)
        self.assertEqual(found("network_security_group", group(), group(rule(priority=200), deny)),
                         set())
        self.assertEqual(found("network_security_group", group(), group(rule(priority=90), deny)),
                         {("101", "high")})
        # Removing the denial is what opens the port.
        self.assertEqual(found("network_security_group", group(deny, rule(priority=200)),
                               group(rule(priority=200))), {("101", "high")})
        partial = deny | {"destination_address_prefix": "10.0.0.4"}
        self.assertEqual(found("network_security_group", group(),
                               group(partial, rule(priority=200))), {("101", "high")})

    def test_unknown_rules(self):
        self.assertEqual(found("network_security_rule", None, rule(None),
                               {"source_address_prefix": True, "id": True}), {("101", "medium")})
        self.assertEqual(found("network_security_rule", None, rule("10.0.0.0/8"), {"id": True}),
                         set())
        self.assertEqual(found("network_security_group", None, {}, {"security_rule": True}), set())
        self.assertEqual(found("network_security_group", {"security_rule": []}, {},
                               {"security_rule": True}), {("101", "medium")})

    def test_address_ranges(self):
        for before, after, lost in (
            (["10.0.0.0/16"], ["10.0.0.0/16", "10.1.0.0/16"], False),
            (["10.0.0.0/24", "10.0.1.0/24"], ["10.0.0.0/23"], False),
            (["10.0.0.0/23"], ["10.0.1.0/24", "10.0.0.0/24"], False),
            (["10.0.0.0/16"], ["10.0.0.0/17"], True),
            (["10.0.0.0/16", "fd00::/48"], ["10.0.0.0/16"], True),
            (["10.0.0.0/16"], [], True),
            (["not a range"], ["not a range"], False),
        ):
            for kind, name in (("virtual_network", "address_space"),
                               ("subnet", "address_prefixes")):
                with self.subTest(kind=kind, before=before, after=after):
                    self.assertEqual(found(kind, {name: before}, {name: after}),
                                     {("109", "high")} if lost else set())
        self.assertEqual(found("subnet", {"address_prefixes": ["10.0.0.0/24"]}, {},
                               {"address_prefixes": True}), {("109", "medium")})
        self.assertEqual(found("virtual_network", {"subnet": [{"name": "a"}, {"name": "b"}]},
                               {"subnet": [{"name": "b"}]}), {("109", "high")})


class FirewallTests(unittest.TestCase):
    def test_default_action_and_allowed_addresses(self):
        def rules(action, *addresses):
            return {"default_action": action, "ip_rules": list(addresses)}
        kind = "storage_account_network_rules"
        for before, after, expected in (
            (rules("Deny"), rules("Allow"), {("104", "high")}),
            (rules("Allow"), rules("Deny"), set()),
            (rules("Deny"), rules("Deny", "203.0.113.4"), set()),
            (rules("Deny"), rules("Deny", "0.0.0.0/1", "128.0.0.0/1"), {("104", "high")}),
            (rules("Deny", "203.0.113.4"), rules("Deny"), set()),
            (rules("Deny"), {}, {("104", "medium")}),
        ):
            with self.subTest(before=before, after=after):
                self.assertEqual(found(kind, before, after), expected)
        self.assertEqual(found(kind, None, rules("Allow")), set())

    def test_removed_list_opens_services_without_default_action(self):
        before = {"ip_range_filter": ["203.0.113.4"]}
        self.assertEqual(found("cosmosdb_account", before, {"ip_range_filter": []}),
                         {("104", "high")})
        for closed in ({"is_virtual_network_filter_enabled": True},
                       {"public_network_access_enabled": False}):
            self.assertEqual(found("cosmosdb_account", before | closed, closed), set())
        self.assertEqual(found("cosmosdb_account", before, {}, {"ip_range_filter": True}),
                         {("104", "medium")})

    def test_database_firewall_rules(self):
        def span(start, end):
            return {"start_ip_address": start, "end_ip_address": end}
        kind, office = "mssql_firewall_rule", span("203.0.113.4", "203.0.113.9")
        self.assertEqual(found(kind, None, span("0.0.0.0", "255.255.255.255")), {("105", "high")})
        self.assertEqual(found(kind, office, span("1.0.0.0", "200.0.0.0")), {("105", "high")})
        self.assertEqual(found(kind, office, span("0.0.0.0", "0.0.0.0")), {("105", "medium")})
        self.assertEqual(found("mongo_cluster_firewall_rule", None, span("0.0.0.0", "0.0.0.0")),
                         set())
        self.assertEqual(found(kind, None, office), set())
        self.assertEqual(found(kind, None, span(None, None), {"start_ip_address": True}),
                         {("105", "medium")})
        self.assertEqual(found("redis_firewall_rule", None,
                               {"start_ip": "0.0.0.0", "end_ip": "255.0.0.0"}), {("105", "high")})


class AccessTests(unittest.TestCase):
    def test_broad_roles(self):
        for name, expected in (("Owner", {("110", "high")}), ("Reader", set()),
                               ("Contributor", {("110", "medium")}),
                               ("Storage Blob Data Contributor", set())):
            self.assertEqual(found("role_assignment", None, {"role_definition_name": name}),
                             expected)
        path = "/providers/Microsoft.Authorization/roleDefinitions/"
        owner = {"role_definition_id": path + "8E3AF657-a8ff-443c-a75c-2fe8c4bcb635"}
        self.assertEqual(found("pim_active_role_assignment", None, owner), {("110", "high")})
        self.assertEqual(found("role_assignment", owner, {"role_definition_name": "Owner"}), set())
        self.assertEqual(found("role_definition", None, {"permissions": [{"actions": ["*"]}]}),
                         {("110", "high")})

    def test_lost_identities(self):
        def identity(kind, *ids):
            return {"identity": [{"type": kind, "identity_ids": list(ids)}]}
        both = identity("SystemAssigned, UserAssigned", "/a")
        for before, after, lost in (
            (both, identity("SystemAssigned"), True),
            (identity("SystemAssigned"), {"identity": []}, True),
            (identity("UserAssigned", "/a", "/b"), identity("UserAssigned", "/A"), True),
            (identity("UserAssigned", "/a"), identity("UserAssigned", "/A", "/b"), False),
            (identity("SystemAssigned"), both, False), ({"identity": []}, both, False),
        ):
            with self.subTest(before=before, after=after):
                self.assertEqual(found("linux_web_app", before, after),
                                 {("112", "medium")} if lost else set())


class RealPlanTests(unittest.TestCase):
    """Plans made with Terraform 1.10.5 and azurerm 5.16.0 over a fabricated state."""

    def scan(self, name, **options):
        plan = load_plan(FIXTURES / f"{name}.plan.json", include_dependencies=True)
        return analyze(plan, include_risk=True, **options)

    def test_weakening_every_resource(self):
        report = self.scan("weaken", include_addresses=True)
        result = {item["address"].split(".")[0][8:]: sorted({
            signal["rule_id"][-3:] for signal in item["signals"]
            if signal["rule_id"].startswith("AO-AZURE-1")})
            for item in report["risk_assessment"]["changes"]}
        self.assertEqual(result, {
            "container_registry": ["103", "106"], "cosmosdb_account": ["104"],
            "key_vault": ["102"], "linux_web_app": ["107", "108", "111", "112"],
            "mssql_firewall_rule": ["105"], "mssql_server": ["102"],
            "network_security_group": ["101"], "network_security_rule": ["101"],
            "role_assignment": ["110"], "storage_container": ["103"],
            "storage_account": ["102", "103", "104", "106", "108"],
            "subnet": ["109"], "virtual_network": ["109"]})

    def test_securing_every_resource_is_silent(self):
        report = self.scan("secure")
        self.assertEqual(report["operation_counts"]["update"], 12)
        self.assertNotIn("AO-AZURE-1", json.dumps(report))

    def test_values_never_leave(self):
        text = json.dumps(self.scan("weaken", include_impact=True))
        for value in ("0.0.0.0", "255.255", "10.0.", "203.0.113", "stexample", "11111111", "AllA"):
            self.assertNotIn(value, text)

    def test_every_rule_has_a_recommendation(self):
        for number in range(101, 118):
            self.assertIn(f"AO-AZURE-{number}", RECOMMENDATIONS)

    def test_malformed_values_are_ignored(self):
        for junk in (None, 1, "x", [], [[{}]], {"a": 1}, [None, 3, "y"]):
            for kind in {kind for item in SETTINGS for kind in item.kinds} | {
                    "azurerm_network_security_group", "azurerm_virtual_network",
                    "azurerm_role_definition", "azurerm_mssql_firewall_rule"}:
                body = dict.fromkeys([item.path.split(".")[0] for item in SETTINGS] + [
                    "security_rule", "address_space", "subnet", "permissions", "identity",
                    "network_acls", "network_rules", "start_ip_address", "end_ip_address"], junk)
                parse_plan({"format_version": "1.2", "resource_changes": [{
                    "address": f"{kind}.a", "mode": "managed", "change": {
                        "actions": ["update"], "before": body, "after": body}}]})


if __name__ == "__main__":
    unittest.main()
