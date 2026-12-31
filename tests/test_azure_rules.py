import json
import unittest

from andesops import azure
from andesops.analysis import analyze
from andesops.plan import parse_plan
from andesops.risk import RECOMMENDATIONS
from andesops.text import render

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
                     "management_lock", "subnet"):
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


if __name__ == "__main__":
    unittest.main()
