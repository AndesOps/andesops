"""What Azure shows about a network, although it is not in the plan."""

import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path

from andesops.cli import main
from andesops.inventory.query import PAGE
from andesops.inventory.reader import InventoryError, parse_inventory

FIXTURES = Path(__file__).parent / "fixtures" / "inventory"
PLAN = json.loads((FIXTURES / "network.plan.json").read_text(encoding="utf-8"))
AZURE = json.loads((FIXTURES / "azure.json").read_text(encoding="utf-8"))
VNET, APP, DATA = (change["change"]["before"]["id"] for change in PLAN["resource_changes"][:3])
RULE = "AO-AZURE-123"


def answer(*rows, total=None):
    return {"count": len(rows), "totalRecords": len(rows) if total is None else total,
            "resultTruncated": "false", "data": list(rows)}


def row(name):
    return copy.deepcopy(next(item for item in AZURE["data"] if item["id"].endswith(name)))


class InventoryTests(unittest.TestCase):
    def scan(self, *args, plan=PLAN, pages=(AZURE,), encoding="utf-8"):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "plan.json"
            source.write_text(json.dumps(plan), encoding="utf-8")
            command = ["scan", "--plan", str(source), *args]
            for number, page in enumerate(pages):
                path = Path(directory) / f"{number}.json"
                path.write_text(json.dumps(page), encoding=encoding)
                command += ["--inventory", str(path)]
            out, error = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(error):
                code = main(command)
        return code, out.getvalue() or error.getvalue()

    def users(self, **options):
        """The kinds of resources that use each network, by its address."""
        _, output = self.scan("--include-addresses", **options)
        return {item["address"]: [user["name"] for user in item.get("used_in_azure_by", [])]
                for item in json.loads(output)["risk_assessment"]["changes"]}

    def test_what_uses_each_network(self):
        network = "azurerm_virtual_network.main"
        self.assertEqual(self.users(), {
            network: ["payments/pe-sql", "payments/nic-worker", "hub/vnet-hub",
                      "dns/privatelink.database.windows.net/app", "payments/orders"],
            "azurerm_subnet.app": ["payments/nic-worker", "payments/orders"],
            "azurerm_subnet.data": ["payments/pe-sql"],
        })

    def test_the_source_of_each_reason(self):
        code, output = self.scan("--fail-on=high")
        report = json.loads(output)
        self.assertEqual(code, 2)
        for item in report["risk_assessment"]["changes"]:
            self.assertEqual(item["rule_id"], RULE)
            for signal in item["signals"]:
                self.assertEqual(signal["source"],
                                 "azure" if signal["rule_id"] == RULE else "plan")
        for name in ("text", "markdown"):
            output = self.scan(f"--format={name}")[1]
            self.assertIn("Seen in Azure:", output)
            self.assertIn("Seen in the plan:", output)
            self.assertNotIn("Seen in", self.scan(f"--format={name}", pages=())[1])

    def test_names_are_hidden_unless_requested(self):
        for name in ("json", "text", "markdown"):
            with self.subTest(format=name):
                output = self.scan(f"--format={name}")[1]
                for secret in ("pe-sql", "vnet-hub", "payments", "/subscriptions/"):
                    self.assertNotIn(secret, output)
                shown = self.scan(f"--format={name}", "--include-addresses")[1]
                self.assertIn("payments/pe-sql", shown)
                self.assertNotIn("/subscriptions/", shown)

    def test_names_cannot_become_markdown(self):
        item = row("/orders")
        item["id"] = item["id"].replace("orders", "[x](y)@someone")
        output = self.scan("--format=markdown", "--include-addresses",
                           pages=[answer(row("/vnet-app"), item)])[1]
        self.assertIn("`payments/[x](y)@someone`", output)

    def test_what_the_plan_manages_is_not_outside(self):
        plan = copy.deepcopy(PLAN)
        for index, name in enumerate(("/pe-sql", "/nic-worker", "/orders", "/app", "/vnet-hub")):
            # Azure does not keep the case of the identifiers.
            plan["resource_changes"].append({
                "address": f"azurerm_thing.x{index}", "mode": "managed",
                "change": {"actions": ["no-op"], "before": {"id": row(name)["id"].upper()}}})
        self.assertEqual(set(map(tuple, self.users(plan=plan).values())), {()})

    def test_a_data_source_or_an_azapi_update_manages_nothing(self):
        for address, mode in (("data.azurerm_linux_web_app.x", "data"),
                              ("azapi_update_resource.x", "managed"),
                              ("azapi_resource_action.x", "managed")):
            plan = copy.deepcopy(PLAN)
            plan["resource_changes"].append({
                "address": address, "mode": mode,
                "change": {"actions": ["no-op"], "before": {"id": row("/orders")["id"]}}})
            with self.subTest(address=address):
                self.assertIn("payments/orders", self.users(plan=plan)["azurerm_subnet.app"])

    def test_only_deleted_or_replaced_networks_are_compared(self):
        for actions, expected in ((["update"], False), (["no-op"], False), (["forget"], False),
                                  (["delete", "create"], True), (["create", "delete"], True)):
            plan = copy.deepcopy(PLAN)
            plan["resource_changes"] = plan["resource_changes"][:1]
            plan["resource_changes"][0]["change"]["actions"] = actions
            with self.subTest(actions=actions):
                output = self.scan("--format=text", plan=plan)[1]
                self.assertEqual(RULE in output, expected)
                if expected:
                    self.assertIn("Will be replaced, and 6 resources outside this plan", output)

    def test_an_association_is_not_its_subnet(self):
        """Its identifier is the one of the subnet."""
        plan = copy.deepcopy(PLAN)
        plan["resource_changes"] = [{
            "address": "azurerm_subnet_route_table_association.app", "mode": "managed",
            "change": {"actions": ["delete"], "before": {"id": APP}}}]
        self.assertNotIn(RULE, self.scan(plan=plan)[1])

    def test_a_subnet_with_a_similar_name(self):
        item = row("/orders")
        item["links"] = [f"{APP}-two", f"{VNET}-two/subnets/app"]
        users = self.users(pages=[answer(row("/vnet-app"), item)])
        self.assertEqual(users["azurerm_subnet.app"], [])
        self.assertEqual(users["azurerm_virtual_network.main"], ["hub/vnet-hub", "payments/orders"])

    def test_a_peering_with_a_network_that_cannot_be_read(self):
        users = self.users(pages=[answer(row("/vnet-app"))])
        self.assertEqual(users["azurerm_virtual_network.main"], ["hub/vnet-hub"])

    def test_a_network_does_not_use_its_own_subnets(self):
        """The plan deletes a subnet of a network that another project manages."""
        plan = copy.deepcopy(PLAN)
        plan["resource_changes"] = [plan["resource_changes"][2]]
        self.assertEqual(self.users(plan=plan), {"azurerm_subnet.data": ["payments/pe-sql"]})

    def test_a_network_without_users(self):
        network = row("/vnet-app")
        network["links"] = None
        output = self.scan("--format=text", pages=[answer(network)])[1]
        self.assertNotIn(RULE, output)
        self.assertNotIn("is unknown", output)

    def test_a_network_that_is_not_in_the_inventory(self):
        for pages in ([answer()], [answer(row("/orders"))]):
            output = self.scan("--format=text", pages=pages)[1]
            self.assertIn("3 networks or subnets that change are not in the Azure inventory", output)
            self.assertNotIn(RULE, output)
        plan = copy.deepcopy(PLAN)
        del plan["resource_changes"][0]["change"]["before"]["id"]
        report = json.loads(self.scan(plan=plan)[1])
        self.assertEqual(report["azure_inventory"]["missing_networks"], [1])

    def test_pages(self):
        rows = AZURE["data"]
        half = [answer(*rows[:4], total=len(rows)), answer(*rows[4:], total=len(rows))]
        self.assertEqual(self.scan(pages=half), self.scan())
        self.assertEqual(self.scan(pages=half[::-1]), self.scan())
        for pages in (half[:1], [half[0], half[0]]):
            code, output = self.scan(pages=pages)
            self.assertEqual(code, 3)
            self.assertIn(f"has 4 of {len(rows)} resources", output)

    def test_the_answer_of_the_command_line(self):
        """`az graph query` uses other names for the same answer."""
        other = {"count": AZURE["count"], "data": AZURE["data"], "skip_token": None,
                 "total_records": AZURE["totalRecords"]}
        self.assertEqual(self.scan(pages=[other]), self.scan())

    def test_files_saved_on_windows(self):
        for encoding in ("utf-16", "utf-8-sig"):
            with self.subTest(encoding=encoding):
                self.assertEqual(self.scan(encoding=encoding), self.scan())

    def test_invalid_inventories(self):
        good = row("/orders")
        for page in ([], {}, {"data": []}, {"data": {}, "totalRecords": 0},
                     {"data": [], "totalRecords": True}, {"data": [], "totalRecords": "0"},
                     answer("text"), answer({"id": good["id"]}), answer(good | {"id": "secret"}),
                     answer(good | {"id": good["id"] + "\n"}), answer(good | {"type": None}),
                     answer(good | {"links": "secret"}), answer(good | {"links": [1]}),
                     answer(good | {"part_of": "secret"})):
            with self.subTest(page=page):
                with self.assertRaises(InventoryError) as caught:
                    parse_inventory([page])
                self.assertNotIn("secret", str(caught.exception))
                code, output = self.scan(pages=[page])
                self.assertEqual(code, 3)
                self.assertTrue(output.startswith("AndesOps: The inventory"))

    def test_unreadable_files(self):
        plan = str(FIXTURES / "network.plan.json")
        for name in ("missing.json", str(Path(__file__))):
            error = io.StringIO()
            with contextlib.redirect_stderr(error):
                self.assertEqual(main(["scan", "--plan", plan, "--inventory", name]), 3)
            self.assertEqual(error.getvalue(),
                             "AndesOps: Unable to read or parse the inventory.\n")

    def test_the_team_can_adjust_the_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / "andesops.toml"
            policy.write_text(f'version = 1\n[[adjust]]\nname = "Lab"\nrules = ["{RULE}"]\n'
                              'attention = "low"\nreason = "It is a lab"\n'
                              'addresses = ["azurerm_subnet.*"]\n', encoding="utf-8")
            report = json.loads(self.scan("--policy", str(policy))[1])
        levels = {signal["attention"] for item in report["risk_assessment"]["changes"]
                  for signal in item["signals"] if signal["rule_id"] == RULE}
        self.assertEqual(levels, {"high", "low"})

    def test_the_plan_alone_gives_the_same_review(self):
        report = json.loads(self.scan("--risk", pages=())[1])
        self.assertNotIn("azure_inventory", report)
        self.assertNotIn(RULE, json.dumps(report))


class RequestTests(unittest.TestCase):
    def ask(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = main(["inventory", *args])
        self.assertEqual(code, 0)
        return json.loads(out.getvalue())

    def test_the_request(self):
        first, second = self.ask(), self.ask("--skip", str(PAGE))
        self.assertEqual(first["options"], {"resultFormat": "objectArray", "$top": 1000, "$skip": 0})
        self.assertEqual(second["options"]["$skip"], 1000)
        self.assertEqual(first["query"], second["query"])
        # Without an order, two pages could repeat or lose resources.
        self.assertTrue(first["query"].endswith("| order by id asc"))

    def test_the_query_asks_only_for_identifiers(self):
        project = self.ask()["query"].split("| project ")[1].split("\n| order")[0]
        self.assertTrue(project.startswith("id, type,\n"))
        self.assertEqual(project.count(" = "), 2)
        self.assertIn("extract_all(", project)
        self.assertIn("tostring(properties.privateEndpoint.id)", project)

    def test_a_negative_page(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            main(["inventory", "--skip", "-1"])
        self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
