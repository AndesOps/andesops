"""What Azure shows about a deleted resource, in cases that the plan cannot tell."""

import contextlib
import copy
import io
import json
import tempfile
import time
import unittest
from pathlib import Path

from andesops.cli import main

FIXTURES = Path(__file__).parent / "fixtures" / "inventory"
NETWORK = json.loads((FIXTURES / "network.plan.json").read_text(encoding="utf-8"))
NETWORK_AZURE = json.loads((FIXTURES / "azure.json").read_text(encoding="utf-8"))["data"]
SUBSCRIPTION = "/subscriptions/00000000-0000-0000-0000-000000000001"
USES, CONTAINS = "AO-AZURE-123", "AO-AZURE-124"


def arm(group, kind, name):
    provider, *kinds = kind.split("/")
    parts = [part for pair in zip(kinds, name.split("/"), strict=True) for part in pair]
    return f"{SUBSCRIPTION}/resourceGroups/{group}/providers/{provider}/{'/'.join(parts)}"


def row(identifier, *links, hosts=(), principals=(), scope="", part_of=""):
    parts = identifier.rpartition("/providers/")[2].split("/")
    return {"id": identifier, "type": "/".join([parts[0], *parts[1::2]]), "links": list(links),
            "hosts": list(hosts), "principals": list(principals), "scope": scope,
            "part_of": part_of}


def change(address, identifier, *actions):
    return {"address": address, "mode": "data" if address.startswith("data.") else "managed",
            "change": {"actions": list(actions or ["delete"]), "before": {"id": identifier}}}


VM = arm("shop", "Microsoft.Compute/virtualMachines", "vm-shop")
NIC = arm("shop", "Microsoft.Network/networkInterfaces", "nic-shop")
DISK = arm("shop", "Microsoft.Compute/disks", "disk-shop")
ADDRESS = arm("shop", "Microsoft.Network/publicIPAddresses", "ip-shop")
STORAGE = arm("data", "Microsoft.Storage/storageAccounts", "stshop")
SERVER = arm("data", "Microsoft.Sql/servers", "sql-shop")
DATABASE = arm("data", "Microsoft.Sql/servers/databases", "sql-shop/orders-db")
ENDPOINT = arm("shop", "Microsoft.Network/privateEndpoints", "pe-sql")
VAULT = arm("data", "Microsoft.KeyVault/vaults", "kv-shop")
SITE = arm("web", "Microsoft.Web/sites", "app-shop")
SITES = arm("web", "Microsoft.Web/serverfarms", "plan-shop")
IDENTITY = arm("web", "Microsoft.ManagedIdentity/userAssignedIdentities", "id-shop")
ALERT = arm("web", "Microsoft.Insights/metricAlerts", "cpu")
ACTIONS = arm("web", "Microsoft.Insights/actionGroups", "on-call")
ROLE = "/providers/Microsoft.Authorization/roleAssignments/"
OF_VM, OF_IDENTITY, OF_PERSON = (f"0000000{number}-0000" for number in range(1, 4))

# A virtual machine with its diagnostics in a storage account and a role on a database, a web
# app with an identity, and their databases and vaults.
AZURE = [
    row(VM, NIC, DISK.upper(), hosts=["stshop.blob.core.windows.net"], principals=[OF_VM]),
    row(f"{VM}/extensions/monitor"),
    row(NIC, VM, ADDRESS, arm("net", "Microsoft.Network/virtualNetworks", "vnet") + "/subnets/a"),
    row(DISK), row(ADDRESS, f"{NIC}/ipConfigurations/main"),
    row(STORAGE, hosts=["stshop.blob.core.windows.net", "stshop.file.core.windows.net"]),
    row(SERVER, ENDPOINT, hosts=["sql-shop.database.windows.net"]),
    row(DATABASE), row(f"{SERVER}/databases/master"),
    row(ENDPOINT, SERVER, hosts=["sql-shop.database.windows.net"]),
    row(f"{NIC}-pe", SERVER, part_of=ENDPOINT),
    row(VAULT, hosts=["kv-shop.vault.azure.net"]),
    row(SITES), row(SITE, SITES, IDENTITY, principals=[OF_IDENTITY],
                    hosts=["app-shop.azurewebsites.net"]),
    row(IDENTITY, principals=[OF_IDENTITY]),
    row(ALERT, VM, ACTIONS), row(ACTIONS),
    row(f"{DATABASE}{ROLE}1", principals=[OF_VM], scope=DATABASE),
    row(f"{VAULT}{ROLE}2", principals=[OF_IDENTITY], scope=VAULT),
    row(f"{VAULT}{ROLE}3", principals=[OF_PERSON], scope=VAULT),
]

# The machine has a role on the whole subscription too.
EVERYWHERE = [*AZURE, row(f"{SUBSCRIPTION}{ROLE}4", principals=[OF_VM], scope=SUBSCRIPTION)]


class Scanner(unittest.TestCase):
    maxDiff = None

    def scan(self, changes, *args, azure=AZURE, **plan):
        raw = {"format_version": "1.2", "complete": True, "planned_values": {},
               "resource_changes": changes} | plan
        with tempfile.TemporaryDirectory() as directory:
            source, inventory = Path(directory) / "plan.json", Path(directory) / "azure.json"
            source.write_text(json.dumps(raw), encoding="utf-8")
            inventory.write_text(json.dumps({"totalRecords": len(azure), "data": azure}),
                                 encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = main(["scan", f"--plan={source}", f"--inventory={inventory}", *args])
        return code, out.getvalue()


class ConnectionTests(Scanner):
    def azure(self, *changes, **options):
        """The names in each group for the first change."""
        report = json.loads(self.scan(list(changes), "--include-addresses", **options)[1])
        item = min(report["risk_assessment"]["changes"], key=lambda one: one["resource_index"])
        return {key: {one["name"] + {"address": " @", "role": " role", "reference": "", "inside": ""}.get(
            one["evidence"], f" {one['evidence']}")
                      for one in found["resources"]}
                for key, found in item["azure"].items() if found["count"]}

    def rules(self, *changes, **options):
        report = json.loads(self.scan(list(changes), **options)[1])
        return {signal["rule_id"] for item in report["risk_assessment"]["changes"]
                for signal in item["signals"]}

    def test_a_virtual_machine(self):
        """Nothing uses it, but it is connected to more than the plan says."""
        self.assertEqual(self.azure(change("azurerm_linux_virtual_machine.x", VM)), {
            "uses": {"shop/nic-shop", "shop/disk-shop", "data/stshop @",
                     "data/sql-shop/orders-db role"}})
        self.assertNotIn(USES, self.rules(change("azurerm_linux_virtual_machine.x", VM)))

    def test_a_storage_account_of_a_virtual_machine(self):
        self.assertEqual(self.azure(change("azurerm_storage_account.x", STORAGE)),
                         {"used_by": {"shop/vm-shop @"}})

    def test_two_machines_with_the_same_storage_account(self):
        """They share it, but one is not connected to the other."""
        azure = [*AZURE, row(f"{VM}-two", hosts=["stshop.blob.core.windows.net"])]
        found = self.azure(change("azurerm_linux_virtual_machine.x", f"{VM}-two"), azure=azure)
        self.assertEqual(found, {"uses": {"data/stshop @"}})

    def test_what_only_watches_is_not_a_user(self):
        azure = [*AZURE, row(arm("web", "Microsoft.Insights/webTests", "ping"), SITE,
                             hosts=["app-shop.azurewebsites.net"])]
        self.assertNotIn("used_by", self.azure(change("azurerm_linux_web_app.x", SITE), azure=azure))

    def test_a_database_and_its_server(self):
        self.assertEqual(self.azure(change("azurerm_mssql_database.x", DATABASE)),
                         {"used_by": {"shop/vm-shop role"}})
        # The server has a private endpoint too, and a database that the plan does not show.
        self.assertEqual(self.azure(change("azurerm_mssql_server.x", SERVER)), {
            "used_by": {"shop/vm-shop role", "shop/pe-sql"},
            "contains": {"data/sql-shop/orders-db"}})

    def test_a_vault_used_through_an_identity(self):
        """A person with a role is not a resource."""
        self.assertEqual(self.azure(change("azurerm_key_vault.x", VAULT)),
                         {"used_by": {"web/app-shop role", "web/id-shop role"}})

    def test_a_role_on_what_contains_it(self):
        """It could use the vault or not, so it is only information."""
        other = arm("ops", "Microsoft.Automation/automationAccounts", "jobs")
        group = f"{SUBSCRIPTION}/resourceGroups/data"
        vault, database = (change("azurerm_key_vault.x", VAULT),
                           change("azurerm_mssql_database.x", DATABASE))

        def found(scope, item):
            azure = [*AZURE, row(other, principals=["00000009-0000"]), row(
                f"{scope}{ROLE}9", principals=["00000009-0000"], scope=scope)]
            self.assertEqual(self.rules(item, azure=azure), self.rules(item, azure=AZURE))
            return self.azure(item, azure=azure).get("reachable_by")

        self.assertEqual(found(SUBSCRIPTION, vault), {"ops/jobs subscription"})
        self.assertEqual(found(group, vault), {"ops/jobs group"})
        self.assertEqual(found(SERVER, database), {"ops/jobs container"})
        # Not a group with a similar name, another resource or the same one, which is a use.
        for scope in (group[:-1], f"{group}s", STORAGE, VAULT):
            self.assertIsNone(found(scope, vault))

    def test_a_closer_role_counts_once(self):
        """The machine has a role on the database and another on the subscription."""
        self.assertEqual(self.azure(change("azurerm_mssql_database.x", DATABASE), azure=EVERYWHERE),
                         {"used_by": {"shop/vm-shop role"}})
        self.assertEqual(self.azure(change("azurerm_key_vault.x", VAULT), azure=EVERYWHERE)
                         ["reachable_by"], {"shop/vm-shop subscription"})
        group = f"{SUBSCRIPTION}/resourceGroups/data"
        azure = [*EVERYWHERE, row(f"{group}{ROLE}9", principals=[OF_VM], scope=group)]
        self.assertEqual(self.azure(change("azurerm_key_vault.x", VAULT), azure=azure)
                         ["reachable_by"], {"shop/vm-shop group"})
        # What the plan deletes too will not use anything.
        self.assertNotIn("reachable_by", self.azure(
            change("azurerm_key_vault.x", VAULT), change("azurerm_linux_virtual_machine.x", VM),
            azure=EVERYWHERE))

    def test_who_could_use_it_in_the_review(self):
        vault = [change("azurerm_key_vault.x", VAULT)]
        self.assertIn("Could also use it: virtual machine shop/vm-shop (by a role on its "
                      "subscription)", self.scan(
                          vault, "--format=text", "--include-addresses", azure=EVERYWHERE)[1])
        hidden = self.scan(vault, "--format=text", azure=EVERYWHERE)[1]
        self.assertIn("Could also use it: 1 virtual machine", hidden)
        self.assertNotIn("vm-shop", hidden)

    def test_other_resources_in_use(self):
        for address, identifier, user in (
                ("azurerm_service_plan.x", SITES, "web/app-shop"),
                ("azurerm_managed_disk.x", DISK, "shop/vm-shop"),
                ("azurerm_network_interface.x", NIC, "shop/vm-shop"),
                ("azurerm_public_ip.x", ADDRESS, "shop/nic-shop"),
                ("azurerm_user_assigned_identity.x", IDENTITY, "web/app-shop"),
                ("azurerm_monitor_action_group.x", ACTIONS, "web/cpu"),
                ("azapi_resource.x", ACTIONS, "web/cpu")):
            with self.subTest(address=address):
                self.assertEqual(self.azure(change(address, identifier))["used_by"], {user})

    def test_a_private_endpoint_is_not_needed_by_its_service(self):
        found = self.azure(change("azurerm_private_endpoint.x", ENDPOINT))
        self.assertNotIn("used_by", found)
        self.assertEqual(found["uses"], {"data/sql-shop"})

    def test_a_resource_group(self):
        """It deletes everything inside, which can be used from other groups."""
        group = f"{SUBSCRIPTION}/resourceGroups/data"
        self.assertEqual(self.azure(change("azurerm_resource_group.x", group)), {
            "used_by": {"shop/vm-shop @", "shop/pe-sql", "web/app-shop role",
                        "web/id-shop role"},
            "contains": {"data/stshop", "data/sql-shop", "data/sql-shop/orders-db", "data/kv-shop"}})
        # What the plan deletes one by one is not a surprise.
        rest = [change(f"azurerm_x.y{number}", name)
                for number, name in enumerate((STORAGE, SERVER, VAULT))]
        self.assertNotIn("contains", self.azure(change("azurerm_resource_group.x", group), *rest))

    def test_a_server_inside_a_deleted_group(self):
        """Its database must be seen although the group disappears too."""
        group = change("azurerm_resource_group.x", f"{SUBSCRIPTION}/resourceGroups/data")
        self.assertEqual(self.azure(change("azurerm_mssql_server.x", SERVER), group)["contains"],
                         {"data/sql-shop/orders-db"})

    def test_what_the_plan_deletes_too_does_not_count(self):
        machine = change("azurerm_linux_virtual_machine.x", VM)
        storage = change("azurerm_storage_account.x", STORAGE)
        self.assertEqual(self.azure(storage, machine), {})
        machine["change"]["actions"] = ["delete", "create"]
        self.assertEqual(self.azure(storage, machine), {"used_by": {"shop/vm-shop @"}})

    def test_what_the_plan_already_connects_does_not_count(self):
        """Without the reference in the plan, it is worth saying even if Terraform manages it."""
        changes = [change("azurerm_storage_account.x", STORAGE, "delete", "create"),
                   change("azurerm_linux_virtual_machine.x", VM, "no-op")]
        self.assertEqual(self.azure(*changes), {"used_by": {"shop/vm-shop @"}})
        reference = {"uri": {"references": ["azurerm_storage_account.x.id",
                                            "azurerm_storage_account.x"]}}
        configuration = {"root_module": {"resources": [
            {"address": item["address"], "mode": "managed", "type": item["address"][:-2],
             "name": "x", "expressions": expressions}
            for item, expressions in zip(changes, ({}, reference), strict=True)]}}
        self.assertEqual(self.azure(*changes, configuration=configuration), {})

    def test_settings_with_the_identifier_of_their_resource(self):
        for address in ("azurerm_storage_account_network_rules.x", "data.azurerm_storage_account.x",
                        "azapi_update_resource.x", "azapi_resource_action.x"):
            with self.subTest(address=address):
                self.assertNotIn(USES, self.scan([change(address, STORAGE)])[1])
        # One resource of Terraform goes and another keeps the same one of Azure.
        self.assertNotIn(USES, self.rules(change("azurerm_old.x", STORAGE),
                                          change("azurerm_storage_account.x", STORAGE, "no-op")))

        # Reading it does not keep it.
        self.assertIn(USES, self.rules(
            change("azurerm_storage_account.x", STORAGE),
            change("data.azurerm_storage_account.x", STORAGE, "read")))

    def test_only_deleted_or_replaced_resources(self):
        for actions, expected in ((["update"], False), (["no-op"], False), (["forget"], False),
                                  (["delete", "create"], True), (["create", "delete"], True)):
            with self.subTest(actions=actions):
                found = self.rules(change("azurerm_storage_account.x", STORAGE, *actions))
                self.assertEqual(USES in found, expected)

    def test_a_similar_name_is_another_resource(self):
        other = arm("data", "Microsoft.Storage/storageAccounts", "stsho")
        azure = [*AZURE, row(other, hosts=["stsho.blob.core.windows.net"])]
        self.assertEqual(self.azure(change("azurerm_storage_account.x", other), azure=azure), {})
        # "0" is the character after "/", so it is next to what the plan deletes.
        azure = [*AZURE, row(f"{SITES}0"), row(f"{SITE}0", f"{SITES}0")]
        self.assertEqual(self.azure(change("azurerm_service_plan.x", SITES), azure=azure),
                         {"used_by": {"web/app-shop"}})
        group = f"{SUBSCRIPTION}/resourceGroups/dat"
        self.assertEqual(self.azure(change("azurerm_resource_group.x", group)), {})

    def test_what_is_not_in_the_inventory(self):
        missing = change("azurerm_key_vault.x", VAULT + "-other")
        code, output = self.scan([missing], "--format=text")
        self.assertEqual(code, 0)
        self.assertIn("1 resource that the plan deletes or replaces is not in the Azure inventory",
                      output)
        # A part of a known resource is known, such as a rule of a security group.
        part = change("azurerm_key_vault_secret.x", f"{VAULT}/secrets/one")
        self.assertNotIn("not in the Azure", self.scan([part], "--format=text")[1])
        # Neither are those of a subscription, which Azure does not list here.
        policy = change("azurerm_subscription_policy_assignment.x",
                        f"{SUBSCRIPTION}/providers/Microsoft.Authorization/policyAssignments/a")
        self.assertNotIn("not in the Azure", self.scan([policy], "--format=text")[1])
        # Other identifiers do not belong to Azure Resource Manager.
        secret = change("azurerm_key_vault_secret.x", "https://kv-shop.vault.azure.net/secrets/a")
        self.assertNotIn("not in the Azure", self.scan([secret], "--format=text")[1])

    def test_the_review(self):
        changes = [change("azurerm_mssql_server.main", SERVER)]
        code, output = self.scan(changes, "--format=text", "--include-addresses", "--fail-on=high")
        self.assertEqual(code, 2)
        for line in (
                "Seen in Azure: Will be deleted, and the plan does not show that 2 resources use "
                "it: 1 private endpoint and 1 virtual machine. [AO-AZURE-123]",
                "Seen in Azure: Will be deleted with 1 resource inside it that the plan does not "
                "show: 1 SQL database. [AO-AZURE-124]",
                "Seen in the plan: ",
                "Used by: private endpoint shop/pe-sql, virtual machine shop/vm-shop (by a role)",
                "Contains: SQL database data/sql-shop/orders-db"):
            self.assertIn(line, output)
        markdown = self.scan(changes, "--format=markdown", "--include-addresses")[1]
        self.assertIn("**Used by:** private endpoint `shop/pe-sql`", markdown)

    def test_names_are_hidden_unless_requested(self):
        for name in ("json", "text", "markdown"):
            with self.subTest(format=name):
                output = self.scan([change("azurerm_mssql_server.main", SERVER)],
                                   f"--format={name}")[1]
                for secret in ("pe-sql", "vm-shop", "orders-db", "subscriptions", "windows.net",
                               OF_VM):
                    self.assertNotIn(secret, output)
        text = self.scan([change("azurerm_linux_virtual_machine.x", VM)], "--format=text")[1]
        self.assertIn("Also connected to: 1 disk, 1 network interface, 1 SQL database and "
                      "1 storage account", text)

    def test_names_cannot_become_markdown(self):
        other = arm("shop", "Microsoft.Web/sites", "[x](y)@someone")
        output = self.scan([change("azurerm_service_plan.x", SITES)], "--format=markdown",
                           "--include-addresses", azure=[row(SITES), row(other, SITES)])[1]
        self.assertIn("`shop/[x](y)@someone`", output)

    def test_a_part_has_its_own_name(self):
        """What is inside must not look like the resource that contains it."""
        for kind, part, name in (("galleries", "images", "1 image definition"),
                                 ("galleries", "others", "1 microsoft.compute/galleries/others")):
            gallery = arm("shop", f"Microsoft.Compute/{kind}", "gal")
            output = self.scan([change("azurerm_shared_image_gallery.x", gallery)],
                               azure=[row(gallery), row(f"{gallery}/{part}/one")])[1]
            self.assertIn(f"does not show: {name}", output)

    def test_an_unknown_type(self):
        thing, other = (arm("x", kind, "one") for kind in ("New.Service/things", "New.Service/a"))
        report = self.scan([change("azurerm_thing.x", thing)], azure=[row(thing), row(other, thing)])
        self.assertIn("1 new.service/a resource.", report[1])

    def test_the_team_can_adjust_the_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / "andesops.toml"
            policy.write_text(f'version = 1\n[[adjust]]\nname = "Lab"\nrules = ["{USES}"]\n'
                              'attention = "low"\nreason = "It is a lab"\n', encoding="utf-8")
            report = json.loads(self.scan([change("azurerm_service_plan.x", SITES)],
                                          f"--policy={policy}")[1])
        signal = next(item for item in report["risk_assessment"]["changes"][0]["signals"]
                      if item["rule_id"] == USES)
        self.assertEqual((signal["attention"], signal["adjusted_by"]), ("low", "Lab"))

    def test_a_large_account(self):
        """A plan that deletes 300 resources, in an account with 20,000."""
        azure = [row(arm(f"g{number % 50}", "Microsoft.Storage/storageAccounts", f"st{number}"),
                     arm("g", "Microsoft.Web/serverfarms", f"p{number % 500}"),
                     hosts=[f"st{number}.blob.core.windows.net"]) for number in range(20_000)]
        azure += [row(arm("g", "Microsoft.Web/serverfarms", f"p{number}")) for number in range(500)]
        changes = [change(f"azurerm_service_plan.p{number}",
                          arm("g", "Microsoft.Web/serverfarms", f"p{number}"))
                   for number in range(300)]
        start = time.monotonic()
        report = json.loads(self.scan(changes, azure=azure)[1])
        self.assertLess(time.monotonic() - start, 30)
        self.assertEqual(report["risk_assessment"]["changes"][0]["azure"]["used_by"]["count"], 40)


class NetworkTests(Scanner):
    """Networks have connections in both directions."""

    def of(self, changes, azure=NETWORK_AZURE, **plan):
        report = json.loads(self.scan(changes, "--include-addresses", azure=azure, **plan)[1])
        return {item["address"]: {one["name"] for one in item["azure"]["used_by"]["resources"]}
                for item in report["risk_assessment"]["changes"] if "azure" in item}

    def test_what_uses_each_network(self):
        rest = {key: value for key, value in NETWORK.items() if key != "resource_changes"}
        self.assertEqual(self.of(NETWORK["resource_changes"], **rest), {
            "azurerm_virtual_network.main": {
                "payments/pe-sql", "payments/nic-worker", "hub/vnet-hub", "payments/orders",
                "dns/privatelink.database.windows.net/app"},
            "azurerm_subnet.app": {"payments/nic-worker", "payments/orders"},
            "azurerm_subnet.data": {"payments/pe-sql"},
            "azurerm_network_interface.web": set(),
        })

    def test_a_network_does_not_use_its_own_subnets(self):
        self.assertEqual(self.of(NETWORK["resource_changes"][2:3]),
                         {"azurerm_subnet.data": {"payments/pe-sql"}})

    def test_a_peering_with_a_network_that_cannot_be_read(self):
        azure = [item for item in NETWORK_AZURE if item["id"].endswith("/vnet-app")]
        self.assertEqual(self.of(NETWORK["resource_changes"][:1], azure),
                         {"azurerm_virtual_network.main": {"hub/vnet-hub"}})

    def test_a_peering_that_the_plan_shows(self):
        main_network = copy.deepcopy(NETWORK["resource_changes"][0])
        main_network["change"]["actions"] = ["delete", "create"]
        hub = next(item["id"] for item in NETWORK_AZURE if item["id"].endswith("/vnet-hub"))
        changes = [main_network, change("azurerm_virtual_network.hub", hub, "no-op")]
        reference = {"tags": {"references": ["azurerm_virtual_network.main.id",
                                             "azurerm_virtual_network.main"]}}
        configuration = {"root_module": {"resources": [
            {"address": f"azurerm_virtual_network.{name}", "mode": "managed",
             "type": "azurerm_virtual_network", "name": name, "expressions": expressions}
            for name, expressions in (("main", {}), ("hub", reference))]}}
        found = self.of(changes, configuration=configuration)["azurerm_virtual_network.main"]
        self.assertNotIn("hub/vnet-hub", found)
        self.assertIn("payments/orders", found)

    def test_the_case_of_an_identifier_does_not_matter(self):
        changes = copy.deepcopy(NETWORK["resource_changes"][2:3])
        changes[0]["change"]["before"]["id"] = changes[0]["change"]["before"]["id"].upper()
        self.assertEqual(self.of(changes), {"azurerm_subnet.data": {"payments/pe-sql"}})


if __name__ == "__main__":
    unittest.main()
