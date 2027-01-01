import json
import unittest
from pathlib import Path

from andesops.analysis import analyze
from andesops.output.text import render
from andesops.review.risk import RECOMMENDATIONS
from andesops.rules.azure import capacity, exposure, protection, settings
from andesops.rules.azure import resource_types as azure
from andesops.terraform.plan import parse_plan

FIXTURES = Path(__file__).parent / "fixtures" / "azurerm"
REPLACE = ["delete", "create"]
ASSOCIATION = "azurerm_subnet_network_security_group_association"


def scan(changes, links=(), **extra):
    """changes: address -> actions; links: (dependent, dependency) addresses."""
    raw = {
        "format_version": "1.2", "complete": True,
        "resource_changes": [
            {"address": address, "mode": "managed", "change": {"actions": actions, **extra}}
            for address, actions in changes.items()],
        "configuration": {"root_module": {"resources": [
            {"address": address, "mode": "managed", "type": address.split(".")[0],
             "name": address.split(".")[1],
             "expressions": {"x": {"references": [b for a, b in links if a == address]}}}
            for address in changes]}},
    }
    return analyze(parse_plan(raw, include_dependencies=True), include_risk=True,
                   include_addresses=True)


def rules(changes, links=(), **extra):
    return {item["address"]: (item["attention"], [s["rule_id"] for s in item["signals"]])
            for item in scan(changes, links, **extra)["risk_assessment"]["changes"]}


class AzureRuleTests(unittest.TestCase):
    def test_lists_are_disjoint_and_namespaced(self):
        self.assertFalse(azure.PERSISTENT_DATA & (azure.TRAFFIC_SETTINGS | azure.ACCESS))
        self.assertFalse(azure.TRAFFIC_SETTINGS & azure.ACCESS)
        for kind in azure.PERSISTENT_DATA | azure.TRAFFIC_SETTINGS | azure.ACCESS:
            self.assertRegex(kind, r"^azurerm_[a-z0-9_]+$")

    def test_every_listed_type_exists_in_the_provider(self):
        # The names of all the types in the schema of azurerm 5.16.0.
        known = set((FIXTURES / "types.txt").read_text(encoding="utf-8").split())
        self.assertEqual(len(known), 1115)
        listed = set().union(*(value for name, value in vars(azure).items()
                               if name.isupper() and isinstance(value, frozenset)))
        listed |= azure.DEFAULT_ACTIONS.keys() | azure.ALLOWED_ADDRESSES.keys()
        for table in (settings.SETTINGS, protection.SETTINGS, protection.COMPARISONS):
            listed |= {kind for item in table for kind in item.kinds}
        self.assertEqual(listed - known, set())

    def test_each_type_has_one_role(self):
        roles = (azure.PERSISTENT_DATA, azure.TRAFFIC_CONTROL, azure.TRAFFIC_SERVICES,
                 azure.ACCESS, azure.IDENTITIES, azure.PROTECTION, azure.OVERSIGHT,
                 azure.ENCRYPTION_KEYS,
                 {azure.DELETION_LOCK, azure.RESOURCE_GROUP})
        self.assertEqual(sum(map(len, roles)), len(set().union(*roles)))

    def test_documented_coverage_matches_the_lists(self):
        text = (Path(__file__).parents[1] / "docs" / "azure-coverage.md").read_text(encoding="utf-8")
        for label, role in (
            ("Data", azure.PERSISTENT_DATA), ("Network rules", azure.TRAFFIC_CONTROL),
            ("Network services", azure.TRAFFIC_SERVICES), ("Access", azure.ACCESS),
            ("Identities", azure.IDENTITIES), ("Protection", azure.PROTECTION),
            ("Oversight", azure.OVERSIGHT), ("Encryption keys", azure.ENCRYPTION_KEYS),
        ):
            self.assertIn(f"| {label} | {len(role)} |", text)
        tables = (*settings.SETTINGS, *protection.SETTINGS, *protection.COMPARISONS,
                  *capacity.COMPARISONS)
        known = {kind for item in tables for kind in item.kinds} | azure.ADDRESS_RANGE_RULES
        known |= {*azure.DEFAULT_ACTIONS, *azure.ALLOWED_ADDRESSES}
        known |= exposure.COLLECTIONS.keys()
        # These have a check of their own instead of a table.
        known |= {f"azurerm_{name}" for name in (
            "monitor_diagnostic_setting", "network_security_group", "network_security_rule",
            "pim_active_role_assignment", "pim_eligible_role_assignment", "role_assignment",
            "role_definition", "subnet", "redis_cache", "mssql_elasticpool")}
        roles = {azure.DELETION_LOCK, azure.RESOURCE_GROUP}.union(
            azure.PERSISTENT_DATA, azure.TRAFFIC_CONTROL, azure.TRAFFIC_SERVICES, azure.ACCESS,
            azure.IDENTITIES, azure.PROTECTION, azure.OVERSIGHT, azure.ENCRYPTION_KEYS)
        either = len(known | roles | azure.TRAFFIC_SETTINGS)
        self.assertIn(f"| Known role | {len(roles)} |", text)
        self.assertIn(f"| Known settings | {len(known)} |", text)
        self.assertIn(f"| Role or settings | {either} |", text)
        self.assertIn(f"The other {1115 - either} types", text)

    def test_services_that_carry_traffic(self):
        address, subnet = "azurerm_public_ip.a", "azurerm_subnet.s"
        for actions in (["delete"], REPLACE):
            self.assertEqual(rules({address: actions})[address],
                             ("high", ["AO-AZURE-002", "AO-RISK-003"]))
        self.assertEqual(rules({address: ["create"]})[address], ("low", ["AO-RISK-008"]))
        firewall = "azurerm_firewall.f"
        self.assertEqual(rules({firewall: ["delete"], subnet: ["delete"]},
                               [(firewall, subnet)])[firewall], ("medium", ["AO-RISK-003"]))

    def test_private_endpoint_belongs_to_its_service(self):
        address, subnet = "azurerm_private_endpoint.a", "azurerm_subnet.s"
        service = "azurerm_search_service.v"
        links = [(address, subnet), (address, service)]
        self.assertEqual(rules({address: ["delete"], subnet: ["no-op"], service: ["delete"]},
                               links)[address], ("medium", ["AO-RISK-003"]))
        self.assertEqual(rules({address: ["delete"], subnet: ["no-op"], service: ["no-op"]},
                               links)[address], ("high", ["AO-AZURE-002", "AO-RISK-003"]))

    def test_lost_protection_oversight_and_identities(self):
        for kind, rule, attention in (
            ("backup_protected_vm", "118", "high"),
            ("data_protection_backup_instance_disk", "118", "high"),
            ("firewall_policy", "118", "high"),
            ("monitor_metric_alert", "118", "medium"),
            ("subscription_policy_assignment", "118", "medium"),
            ("user_assigned_identity", "004", "medium"),
        ):
            address = f"azurerm_{kind}.a"
            with self.subTest(kind=kind):
                self.assertEqual(rules({address: ["delete"]})[address],
                                 (attention, [f"AO-AZURE-{rule}", "AO-RISK-003"]))
                self.assertEqual(rules({address: ["create"]})[address], ("low", ["AO-RISK-008"]))
        target = "azurerm_linux_virtual_machine.v"
        alert = "azurerm_monitor_metric_alert.a"
        self.assertEqual(rules({alert: ["delete"], target: ["delete"]}, [(alert, target)])[alert],
                         ("medium", ["AO-RISK-003"]))

    def test_losing_data_is_high_without_dependents(self):
        for actions in (["delete"], REPLACE, ["create", "delete"]):
            with self.subTest(actions=actions):
                self.assertEqual(
                    rules({"azurerm_mssql_database.a": actions})["azurerm_mssql_database.a"],
                    ("high", ["AO-AZURE-001", "AO-RISK-003"]))
        self.assertEqual(rules({"azurerm_mssql_database.a": ["update"]}),
                         {"azurerm_mssql_database.a": ("low", ["AO-RISK-006"])})

    def test_deleted_network_control_depends_on_its_target(self):
        address, subnet = f"{ASSOCIATION}.a", "azurerm_subnet.s"
        link = [(address, subnet)]
        self.assertEqual(rules({address: ["delete"], subnet: ["no-op"]}, link)[address][0], "high")
        self.assertEqual(rules({address: ["delete"]})[address][0], "high")
        self.assertEqual(rules({address: ["delete"], subnet: ["delete"]}, link)[address],
                         ("medium", ["AO-RISK-003"]))

    def test_new_rule_matters_only_on_an_existing_target(self):
        rule, group = "azurerm_network_security_rule.r", "azurerm_network_security_group.g"
        resource_group = "azurerm_resource_group.rg"
        links = [(rule, group), (rule, resource_group)]
        existing = {rule: ["create"], group: ["no-op"], resource_group: ["no-op"]}
        self.assertEqual(rules(existing, links)[rule], ("medium", ["AO-AZURE-003"]))
        new = {rule: ["create"], group: ["create"], resource_group: ["no-op"]}
        self.assertEqual(rules(new, links)[rule], ("low", ["AO-RISK-008"]))

    def test_updates_to_rules_access_and_locks(self):
        for address, actions, expected in (
            ("azurerm_network_security_group.a", ["update"], ("medium", ["AO-AZURE-003"])),
            ("azurerm_role_assignment.a", ["create"], ("medium", ["AO-AZURE-005"])),
            ("azurerm_role_assignment.a", ["delete"], ("medium", ["AO-AZURE-004", "AO-RISK-003"])),
            ("azurerm_management_lock.a", ["delete"], ("high", ["AO-AZURE-006", "AO-RISK-003"])),
            ("azurerm_management_lock.a", ["create"], ("low", ["AO-RISK-008"])),
            ("other_role_assignment.a", ["create"], ("low", ["AO-RISK-008"])),
        ):
            with self.subTest(address=address, actions=actions):
                self.assertEqual(rules({address: actions})[address], expected)

    def test_tag_only_updates_stay_low(self):
        found = rules({"azurerm_firewall.a": ["update"]}, before={"tags": {}},
                      after={"tags": {"a": "b"}})
        self.assertEqual(found["azurerm_firewall.a"], ("low", ["AO-RISK-007"]))

    def test_type_inside_a_module_is_recognized(self):
        raw = {"format_version": "1.2", "complete": True, "resource_changes": [
            {"address": 'module.a["x.y"].azurerm_key_vault.kv[0]', "mode": "managed",
             "change": {"actions": ["delete"]}}]}
        report = analyze(parse_plan(raw, include_dependencies=True), include_risk=True)
        self.assertEqual(report["risk_assessment"]["changes"][0]["rule_id"], "AO-AZURE-001")

    def test_every_notable_signal_has_a_recommendation(self):
        for kind in ("mssql_database", "network_security_rule", "role_assignment",
                     "management_lock", "subnet", "public_ip", "user_assigned_identity",
                     "backup_protected_vm", "monitor_metric_alert"):
            for actions in (["delete"], REPLACE, ["update"], ["create"], ["forget"]):
                for item in scan({f"azurerm_{kind}.a": actions})["risk_assessment"]["changes"]:
                    for signal in item["signals"]:
                        if signal["attention"] != "low":
                            self.assertIn(signal["rule_id"], RECOMMENDATIONS)


class CauseTests(unittest.TestCase):
    def test_only_attribute_names_are_kept(self):
        raw = {"format_version": "1.2", "complete": True, "resource_changes": [{
            "address": "t.a", "mode": "managed", "action_reason": "replace_because_cannot_update",
            "change": {"actions": REPLACE, "replace_paths": [
                ["name"], ["block", {"password": "HIDDEN"}, "x"], ["map", "HIDDEN"],
                ["HIDDEN VALUE"], [], [1], "name", None]}}]}
        report = analyze(parse_plan(raw, include_dependencies=True), include_risk=True)
        report["decision"] = "advisory"
        item = report["risk_assessment"]["changes"][0]
        self.assertEqual(item["replacement_attributes"], ["block", "map", "name"])
        self.assertIn("Cause: block, map, name cannot be changed in place.", render(report))
        self.assertNotIn("HIDDEN", json.dumps(report))

    def test_unknown_reason_is_discarded(self):
        raw = {"format_version": "1.2", "complete": True, "resource_changes": [
            {"address": "t.a", "mode": "managed", "action_reason": "HIDDEN",
             "change": {"actions": ["delete"], "replace_paths": {"HIDDEN": 1}}}]}
        self.assertIsNone(parse_plan(raw).changes[0].action_reason)
        self.assertEqual(parse_plan(raw).changes[0].replacement_attributes, ())


class TextTests(unittest.TestCase):
    def test_low_changes_are_listed_and_long_reports_are_cut(self):
        report = scan({f"azurerm_subnet.s{n}": ["create"] for n in range(60)})
        report["decision"] = "advisory"
        text = render(report)
        self.assertIn("  - azurerm_subnet.s0: create", text)
        self.assertIn("10 more changes not shown", text)

    def test_descriptions_are_text(self):
        def level(address, **changed):
            before = {"description": "a", "notes": "a", "scope": "a"}
            raw = {"format_version": "1.2", "complete": True, "resource_changes": [
                {"address": address, "mode": "managed", "change": {
                    "actions": ["update"], "before": before, "after": before | changed,
                    "after_unknown": {}}}]}
            [item] = analyze(parse_plan(raw, include_dependencies=True),
                             include_risk=True)["risk_assessment"]["changes"]
            return item["attention"], item["signals"][0]["rule_id"]

        for address in ("azurerm_role_assignment.a", "module.m.azuread_group.a[0]"):
            self.assertEqual(level(address, description="b", notes="b"), ("low", "AO-RISK-007"))
            self.assertEqual(level(address, description="b", scope="b")[0], "medium")
        # Other providers can use the description for something else.
        self.assertEqual(level("t.a", description="b")[0], "medium")


if __name__ == "__main__":
    unittest.main()
