import copy
import json
import random
import unittest

from andesops.analysis import analyze
from andesops.rules.azure import azapi
from andesops.rules.azure.arm_types import TYPES
from andesops.terraform.plan import parse_plan

IDS = "/subscriptions/x/resourceGroups/rg/providers/Microsoft.Network"


def change(address, action, arm=None, before=None, after=None, unknown=None, **fields):
    """Bodies are given as the content of `properties`, unless they have a slash."""
    def value(body):
        if body is None:
            return None
        top = {name[1:]: item for name, item in body.items() if name.startswith("/")}
        rest = {name: item for name, item in body.items() if not name.startswith("/")}
        return {"type": f"{arm}@2024-01-01", "body": top | {"properties": rest}} | fields
    return {"address": address, "mode": "managed", "change": {
        "actions": action.split("+"), "before": value(before), "after": value(after),
        "after_unknown": unknown or {}}}


def scan(*changes, links=()):
    raw = {"format_version": "1.2", "complete": True, "resource_changes": list(changes),
           "configuration": {"root_module": {"resources": [
               {"address": item["address"], "mode": "managed",
                "type": item["address"].split(".")[0], "name": item["address"].split(".")[1],
                "expressions": {"x": {"references": [
                    b for a, b in links if a == item["address"]]}}} for item in changes]}}}
    report = analyze(parse_plan(raw, include_dependencies=True), include_risk=True,
                     include_addresses=True)
    return {item["address"]: sorted({(signal["rule_id"].removeprefix("AO-"), signal["attention"])
                                     for signal in item["signals"]})
            for item in report["risk_assessment"]["changes"]}


def update(arm, before, after, unknown=None, address="azapi_resource.x", **fields):
    [found] = scan(change(address, "update", arm, before, after, unknown, **fields)).values()
    return [item for item in found if not item[0].startswith("RISK")]


class RoleTests(unittest.TestCase):
    def test_deleting_uses_the_rules_of_azure(self):
        for arm, rule in (
            ("Microsoft.Sql/servers/databases", ("AZURE-001", "high")),
            ("microsoft.sql/SERVERS/databases", ("AZURE-001", "high")),
            ("Microsoft.Storage/storageAccounts", ("AZURE-001", "high")),
            ("Microsoft.Network/networkSecurityGroups/securityRules", ("AZURE-002", "high")),
            ("Microsoft.Authorization/locks", ("AZURE-006", "high")),
            ("Microsoft.Authorization/roleAssignments", ("AZURE-004", "medium")),
        ):
            with self.subTest(arm=arm):
                found = scan(change("azapi_resource.x", "delete", arm, {}))
                self.assertIn(rule, found["azapi_resource.x"])

    def test_unknown_types_use_the_general_rules(self):
        for arm in ("Microsoft.New/things", "", "@", "Microsoft.Storage"):
            found = scan(change("azapi_resource.x", "delete", arm, {}))
            self.assertEqual(found["azapi_resource.x"], [("RISK-003", "medium")])

    def test_settings_of_another_resource_are_not_its_data(self):
        found = scan(change("azapi_resource.x", "delete",
                            "Microsoft.Storage/storageAccounts/blobServices", {}))
        self.assertEqual(found["azapi_resource.x"], [("RISK-003", "medium")])

    def test_the_table_is_consistent(self):
        rows = [line.split() for line in TYPES.strip().splitlines()]
        self.assertEqual(len({arm.lower() for arm, _ in rows}), len(rows))
        self.assertTrue(set(azapi.PROPERTIES) <= {f"azurerm_{name}" for _, name in rows})

    def test_every_translated_setting_is_used_by_a_rule(self):
        # The others are read by the functions that need several values at once.
        together = {
            "auth_settings_v2.auth_enabled", "capacity", "family", "firewall_policy_id",
            "is_virtual_network_filter_enabled", "private_cluster_enabled", "shard_count",
            "sku.tier", "sku_name", "waf_configuration.enabled", "waf_configuration.firewall_mode",
            "enabled_log.category", "enabled_log.category_group", "role_definition_id",
            "permissions.actions", "address_prefixes", "address_space", "subnet.name"}
        for kind, items in azapi.PROPERTIES.items():
            for item in items:
                with self.subTest(kind=kind, path=item.path):
                    self.assertTrue(item.path in azapi._USED.get(kind, {})
                                    or item.path in together)


class SettingTests(unittest.TestCase):
    CASES = (
        ("Microsoft.Storage/storageAccounts", "publicNetworkAccess", "Disabled", "Enabled", "102",
         "high"),
        ("Microsoft.Storage/storageAccounts", "allowBlobPublicAccess", False, True, "103", "medium"),
        ("Microsoft.Storage/storageAccounts", "allowSharedKeyAccess", False, True, "106", "medium"),
        ("Microsoft.Storage/storageAccounts", "minimumTlsVersion", "TLS1_2", "TLS1_0", "107",
         "medium"),
        ("Microsoft.Storage/storageAccounts", "supportsHttpsTrafficOnly", True, False, "108",
         "medium"),
        ("Microsoft.Storage/storageAccounts", "/sku", {"name": "Standard_GRS"},
         {"name": "Standard_LRS"}, "115", "medium"),
        ("Microsoft.Storage/storageAccounts", "networkAcls", {"defaultAction": "Deny"},
         {"defaultAction": "Allow"}, "104", "high"),
        ("Microsoft.Storage/storageAccounts", "encryption",
         {"keyvaultproperties": {"keyname": "k"}}, {"keyvaultproperties": {"keyname": ""}}, "113",
         "medium"),
        ("Microsoft.Storage/storageAccounts/blobServices", "deleteRetentionPolicy", {"days": 30},
         {"days": 7}, "114", "medium"),
        ("Microsoft.Storage/storageAccounts/blobServices/containers", "publicAccess", "None",
         "Blob", "103", "high"),
        ("Microsoft.CognitiveServices/accounts", "disableLocalAuth", True, False, "106", "medium"),
        ("Microsoft.KeyVault/vaults", "enablePurgeProtection", True, False, "117", "high"),
        ("Microsoft.Sql/servers", "minimalTlsVersion", "1.2", "1.0", "107", "medium"),
        ("Microsoft.Sql/servers/databases", "/sku", {"name": "GP_Gen5", "capacity": 8},
         {"name": "GP_Gen5", "capacity": 2}, "119", "medium"),
        ("Microsoft.Sql/servers/databases", "/sku", {"name": "GP_Gen5_8"}, {"name": "GP_Gen5_2"},
         "119", "medium"),
        ("Microsoft.Sql/servers/databases/transparentDataEncryption", "state", "Enabled",
         "Disabled", "113", "medium"),
        ("Microsoft.Sql/servers/encryptionProtector", "serverKeyName", "vault_key_1",
         "ServiceManaged", "113", "medium"),
        ("Microsoft.DBforPostgreSQL/flexibleServers", "highAvailability",
         {"mode": "ZoneRedundant"}, {"mode": "Disabled"}, "115", "medium"),
        ("Microsoft.Compute/virtualMachines", "securityProfile", {"encryptionAtHost": True},
         {"encryptionAtHost": False}, "113", "medium"),
        ("Microsoft.Web/sites", "siteConfig", {"ftpsState": "Disabled"},
         {"ftpsState": "AllAllowed"}, "111", "medium"),
        ("Microsoft.Web/sites/config", "remoteDebuggingEnabled", False, True, "111", "medium"),
        ("Microsoft.App/containerApps", "template",
         {"containers": [{"resources": {"memory": "2Gi"}}]},
         {"containers": [{"resources": {"memory": "1Gi"}}]}, "119", "medium"),
        ("Microsoft.Network/virtualNetworks", "addressSpace",
         {"addressPrefixes": ["10.0.0.0/16"]}, {"addressPrefixes": ["10.0.0.0/17"]}, "109",
         "high"),
        ("Microsoft.Authorization/roleAssignments", "roleDefinitionId", "/x/unknown",
         "/x/8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "110", "high"),
        ("Microsoft.Insights/diagnosticSettings", "logs",
         [{"category": "a", "enabled": True}, {"category": "b", "enabled": True}],
         [{"category": "a", "enabled": True}, {"category": "b", "enabled": False}], "116",
         "medium"),
        ("Microsoft.Network/virtualNetworks/subnets", "networkSecurityGroup",
         {"id": f"{IDS}/a"}, None, "002", "high"),
    )

    def test_settings(self):
        for arm, name, safe, weak, rule, attention in self.CASES:
            with self.subTest(arm=arm, name=name):
                found = update(arm, {name: safe}, {name: weak})
                self.assertIn((f"AZURE-{rule}", attention), found)
                back = update(arm, {name: weak}, {name: safe})
                self.assertNotIn(f"AZURE-{rule}", [item[0] for item in back
                                                   if item != ("AZURE-005", "medium")])
                self.assertEqual([item for item in update(arm, {name: safe}, {name: safe})
                                  if item[0] != "AZURE-005"
                                  and item[0] != "AZURE-003"], [])

    def test_a_property_that_is_no_longer_sent(self):
        arm = "Microsoft.Storage/storageAccounts"
        self.assertEqual(update(arm, {"minimumTlsVersion": "TLS1_2"}, {}),
                         [("AZURE-107", "medium")])
        # An update resource changes only what it writes.
        self.assertEqual(update(arm, {"minimumTlsVersion": "TLS1_2"}, {},
                                address="azapi_update_resource.x"), [])

    def test_unknown_values(self):
        arm, body = "Microsoft.Storage/storageAccounts", {"publicNetworkAccess": "Disabled"}
        for unknown in ({"body": True}, {"body": {"properties": True}},
                        {"body": {"properties": {"publicNetworkAccess": True}}}):
            self.assertIn(("AZURE-102", "medium"), update(arm, body, {}, unknown))
        self.assertEqual(update(arm, body, body, {"output": True, "body": {"properties": {}}}), [])

    def test_a_body_written_as_text(self):
        def item(access):
            return {"type": "Microsoft.Storage/storageAccounts@2023-01-01",
                    "body": json.dumps({"properties": {"publicNetworkAccess": access}})}
        raw = change("azapi_resource.x", "update")
        raw["change"] |= {"before": item("Disabled"), "after": item("Enabled")}
        self.assertIn(("AZURE-102", "high"), scan(raw)["azapi_resource.x"])
        raw["change"]["after"]["body"] = "{"
        self.assertIn(("AZURE-102", "medium"), scan(raw)["azapi_resource.x"])

    def test_security_rules(self):
        def rule(source, port="22"):
            return {"name": "a", "properties": {
                "direction": "Inbound", "access": "Allow", "protocol": "Tcp", "priority": 100,
                "sourceAddressPrefix": source, "destinationPortRange": port,
                "destinationAddressPrefix": "*"}}
        group = "Microsoft.Network/networkSecurityGroups"
        self.assertIn(("AZURE-101", "high"), update(
            group, {"securityRules": [rule("10.0.0.0/8")]}, {"securityRules": [rule("*")]}))
        self.assertNotIn("AZURE-101", str(update(
            group, {"securityRules": [rule("*")]}, {"securityRules": [rule("10.0.0.0/8")]})))
        [found] = scan(change("azapi_resource.x", "create", f"{group}/securityRules",
                              after=rule("Internet")["properties"])).values()
        self.assertIn(("AZURE-101", "high"), found)
        [found] = scan(change("azapi_resource.x", "create", group, after={},
                              unknown={"body": {"properties": {"securityRules": [
                                  {"properties": {"sourceAddressPrefix": True}}]}}})).values()
        self.assertIn(("AZURE-101", "medium"), found)

    def test_addresses_of_a_database(self):
        def rule(start, end):
            return {"startIpAddress": start, "endIpAddress": end}
        arm, narrow = "Microsoft.Sql/servers/firewallRules", rule("10.0.0.1", "10.0.0.2")
        for after, attention in ((rule("0.0.0.0", "255.255.255.255"), "high"),
                                 (rule("0.0.0.0", "0.0.0.0"), "medium")):
            self.assertIn(("AZURE-105", attention), update(arm, narrow, after))
        self.assertIn(("AZURE-105", "medium"), update(arm, narrow, narrow, {"body": True}))
        self.assertNotIn("AZURE-105", str(update(arm, narrow, narrow)))

    def test_azure_firewall(self):
        def group(kind, action, **rule):
            return {"ruleCollections": [{"action": {"type": action}, "rules": [
                {"ruleType": kind, "sourceAddresses": ["*"], "destinationAddresses": ["*"],
                 "destinationPorts": ["*"], "ipProtocols": ["Any"]} | rule]}]}
        arm = "Microsoft.Network/firewallPolicies/ruleCollectionGroups"
        for body, rule in (
            (group("NetworkRule", "Allow"), "121"), (group("NetworkRule", "Deny"), None),
            (group("NatRule", "DNAT", destinationPorts=["3389"]), "101"),
            (group("ApplicationRule", "Allow", targetFqdns=["*"], protocols=[
                {"protocolType": "Https", "port": 443}]), "121"),
        ):
            with self.subTest(body=body):
                found = str(update(arm, {}, body))
                self.assertEqual("AZURE-121" in found or "AZURE-101" in found, rule is not None)
                self.assertTrue(rule is None or f"AZURE-{rule}" in found)

    def test_groups_of_nodes_are_compared_by_name(self):
        def pools(**counts):
            return {"agentPoolProfiles": [{"name": name, "count": count}
                                          for name, count in counts.items()]}
        arm = "Microsoft.ContainerService/managedClusters"
        self.assertEqual(update(arm, pools(a=3, b=1), pools(b=1, a=3)), [])
        self.assertEqual(update(arm, pools(a=3, b=1), pools(b=1, a=2)), [("AZURE-119", "medium")])

    def test_identities(self):
        arm, both = "Microsoft.Web/sites", [{"type": "SystemAssigned", "identity_ids": []}]
        self.assertEqual(update(arm, {}, {}, identity=both), [])
        raw = change("azapi_resource.x", "update", arm, {}, {}, identity=both)
        raw["change"]["after"]["identity"] = []
        self.assertIn(("AZURE-112", "medium"), scan(raw)["azapi_resource.x"])
        self.assertIn(("AZURE-112", "medium"), update(
            arm, {"/identity": {"type": "UserAssigned", "userAssignedIdentities": {"/a": {}}}},
            {"/identity": {"type": "UserAssigned", "userAssignedIdentities": {"/b": {}}}}))


class ExistingTests(unittest.TestCase):
    """Resources of azapi that change something that already exists."""

    def test_update_resource(self):
        arm = "Microsoft.Sql/servers/databases"
        found = scan(change("azapi_update_resource.x", "create", arm, after={}))
        self.assertEqual(found["azapi_update_resource.x"], [("AZURE-122", "medium")])
        found = scan(change("azapi_update_resource.x", "delete", arm, {}))
        self.assertEqual(found["azapi_update_resource.x"], [("RISK-004", "medium")])
        self.assertIn(("AZURE-119", "medium"), update(
            arm, {"/sku": {"name": "P2"}}, {"/sku": {"name": "S0"}},
            address="azapi_update_resource.x"))

    def test_actions(self):
        for fields, action, expected in (
            ({}, "create", ("AZURE-122", "medium")),
            ({"method": "GET"}, "create", ("RISK-008", "low")),
            ({"method": "DELETE"}, "create", ("AZURE-122", "high")),
            ({"method": "delete", "when": "destroy"}, "create", ("RISK-008", "low")),
            ({"method": "DELETE", "when": "destroy"}, "delete", ("AZURE-122", "high")),
            ({"method": "DELETE", "when": "apply"}, "delete", ("RISK-004", "medium")),
        ):
            with self.subTest(fields=fields, action=action):
                item = change("azapi_resource_action.x", action, "Microsoft.Compute/disks",
                              **{"before" if action == "delete" else "after": {}}, **fields)
                self.assertIn(expected, scan(item)["azapi_resource_action.x"])


class SafetyTests(unittest.TestCase):
    def test_random_bodies(self):
        """The same body is never reported, junk never fails, and no value leaves."""
        chance = random.Random(11)
        junk = [None, True, 0, -1, "", "ZZLEAK", [], {}, ["ZZLEAK"], [{"ZZLEAK": 1}], [[{}]]]
        cases = [(arm, {name: safe}) for arm, name, safe, *_ in SettingTests.CASES]

        def mutate(value):
            if isinstance(value, (dict, list)) and value and chance.random() < 0.8:
                key = chance.choice(list(value) if isinstance(value, dict)
                                    else range(len(value)))
                value[key] = mutate(value[key])
                return value
            return copy.deepcopy(chance.choice(junk))

        for _ in range(3000):
            arm, body = chance.choice(cases)
            address = chance.choice(["azapi_resource.x", "azapi_update_resource.x"])
            one = mutate(change(address, "update", arm, copy.deepcopy(body), {})["change"]["before"])
            two = mutate(copy.deepcopy(one))
            one, two = (item if isinstance(item, dict) else {} for item in (one, two))
            for before, after in ((one, two), (two, two)):
                item = {"address": address, "mode": "managed", "change": {
                    "actions": ["update"], "before": before, "after": after,
                    "after_unknown": chance.choice([
                        {"body": True}, {"body": {"properties": True}}, {"identity": True},
                        {"body": {"properties": {name: True for name in body}}}])
                    if before is not after else {}}}
                plan = parse_plan({"format_version": "1.2", "complete": True,
                                   "resource_changes": [item]})
                self.assertNotIn("ZZLEAK", str(plan))
                if before is after:
                    self.assertEqual(plan.changes[0].weakened, ())


if __name__ == "__main__":
    unittest.main()
