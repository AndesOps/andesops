import contextlib
import io
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import patch

from andesops.cli import main
from andesops.output import markdown, text
from andesops.policy import PolicyError, load_policy, parse_policy, plan_date
from andesops.review import reach

ROOT = Path(__file__).parents[1]
RENAME = ROOT / "tests" / "fixtures" / "azurerm" / "rename.plan.json"
VNET = "azurerm_virtual_network.lab"
ACCEPT = f"""
[[accept]]
name = "ok"
operations = ["replace"]
addresses = ["{VNET}", 'azurerm_subnet.lab["app"]']
reason = "planned"
expires = 2026-12-31
"""


def adjust(attention, rules, extra="", name="ours"):
    return (f'\n[[adjust]]\nname = "{name}"\nreason = "r"\nattention = "{attention}"\n'
            f"rules = {json.dumps(rules)}\n{extra}")


class PolicyTests(unittest.TestCase):
    def scan(self, policy, *args, plan=None):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "andesops.toml"
            path.write_text(policy, encoding="utf-8")
            source = Path(directory) / "plan.json"
            source.write_text(json.dumps(plan) if plan else RENAME.read_text(encoding="utf-8"),
                              encoding="utf-8")
            out, error = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(error):
                code = main(["scan", "--plan", str(source), "--policy", str(path), *args])
        return code, json.loads(out.getvalue()) if out.getvalue() else error.getvalue()

    def signals(self, report, address=VNET):
        return {signal["rule_id"]: signal for item in report["risk_assessment"]["changes"]
                if item["address"] == address for signal in item["signals"]}

    def test_adjusting_a_rule(self):
        lower = 'version = 1\nfail_on = "high"' + adjust("low", ["AO-RISK-001"])
        code, report = self.scan(lower, "--include-addresses")
        self.assertEqual((code, report["policy"]["above_threshold"]), (0, []))
        signal = self.signals(report)["AO-RISK-001"]
        self.assertEqual((signal["attention"], signal["adjusted_from"], signal["adjusted_by"]),
                         ("low", "high", "ours"))
        self.assertEqual({(item["rule"], item["rule_id"], item["usual_attention"],
                           item["attention"]) for item in report["policy"]["adjusted"]},
                         {("ours", "AO-RISK-001", "high", "low")})

        only = f"addresses = [\"{VNET}\"]"
        code, report = self.scan('version = 1\nfail_on = "high"' + adjust(
            "medium", ["AO-RISK-001"], only), "--include-addresses")
        self.assertEqual(code, 2)
        self.assertEqual(len(report["policy"]["adjusted"]), 1)
        self.assertIsNone(self.signals(report, 'azurerm_subnet.lab["app"]')[
            "AO-RISK-001"]["adjusted_from"])

    def test_the_highest_adjustment_counts(self):
        rules = [adjust("low", ["AO-RISK-001"]), adjust("medium", ["AO-RISK-001"], name="b")]
        for order in (rules, rules[::-1]):
            report = self.scan("version = 1" + "".join(order), "--include-addresses")[1]
            self.assertEqual(self.signals(report)["AO-RISK-001"]["adjusted_by"], "b")

    def test_an_adjustment_never_hides_what_is_critical_or_denied(self):
        policy = ("version = 1" + adjust("low", ["AO-RISK-001", "AO-RISK-003"])
                  + f'\n[[critical]]\nname = "c"\naddresses = ["{VNET}"]')
        report = self.scan(policy, "--include-addresses")[1]
        self.assertIn(self.signals(report)["AO-RISK-009"]["attention"], ("medium", "high"))
        policy = ("version = 1" + adjust("low", ["AO-RISK-001"])
                  + f'\n[[deny]]\nname = "d"\naddresses = ["{VNET}"]')
        self.assertEqual(self.scan(policy)[0], 2)

    def test_adjustments_are_written_in_the_review(self):
        for output in ("text", "markdown"):
            with self.subTest(output=output), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "andesops.toml"
                path.write_text("version = 1" + adjust("low", ["AO-RISK-001"]), encoding="utf-8")
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    main(["scan", "--plan", str(RENAME), "--policy", str(path),
                          "--format", output])
                self.assertRegex(out.getvalue(),
                                 "Adjusted by .ours.: AO-RISK-001 is low instead of high in ")

    def test_invalid_adjustments(self):
        for policy in (
            adjust("none", ["AO-RISK-001"]), adjust("low", ["AO-RISK-009"]),
            adjust("low", ["AO-AZURE-999"]), adjust("low", []), adjust("low", ["AO-*"]),
            adjust("low", ["AO-RISK-001"]).replace('reason = "r"', ""),
            adjust("low", ["AO-RISK-001"], "expires = 2027-01-01"),
        ):
            with self.subTest(policy=policy):
                self.assertEqual(self.scan("version = 1" + policy)[0], 3)

    def test_types_include_the_equivalent_of_azapi(self):
        plan = {"format_version": "1.2", "complete": True, "resource_changes": [{
            "address": "azapi_resource.db", "mode": "managed", "change": {
                "actions": ["delete"], "after": None, "before": {
                    "type": "Microsoft.Sql/servers/databases@2023-08-01", "body": {}}}}]}
        for types, code in (("azurerm_mssql_*", 2), ("azapi_*", 2), ("azurerm_storage_*", 0)):
            policy = f'version = 1\n[[deny]]\nname = "d"\ntypes = ["{types}"]'
            self.assertEqual(self.scan(policy, plan=plan)[0], code)

    def test_threshold_blocks_and_exceptions_are_narrow(self):
        code, report = self.scan('version = 1\nfail_on = "high"')
        self.assertEqual((code, len(report["policy"]["above_threshold"])), (2, 2))
        code, report = self.scan('version = 1\nfail_on = "high"' + ACCEPT)
        self.assertEqual((code, report["decision"]), (0, "policy_passed"))
        self.assertEqual(len(report["policy"]["accepted"]), 2)
        code, report = self.scan('version = 1\nfail_on = "medium"' + ACCEPT)
        self.assertEqual((code, len(report["policy"]["above_threshold"])), (2, 2))

    def test_expiry_uses_the_plan_time(self):
        policy = 'version = 1\nfail_on = "high"' + ACCEPT
        plan = json.loads(RENAME.read_text(encoding="utf-8"))
        for timestamp, code in (("2026-12-31T23:59:59Z", 0), ("2027-01-01T00:00:00Z", 2),
                                (None, 2), ("yesterday", 2), (5, 2)):
            plan["timestamp"] = timestamp
            with self.subTest(timestamp=timestamp):
                found, report = self.scan(policy, plan=plan)
                self.assertEqual(found, code)
                self.assertEqual(report["policy"]["inactive_exceptions"], ["ok"] if code else [])

    def test_exceptions_never_override_stronger_rules(self):
        deny = f'\n[[deny]]\nname = "never"\naddresses = ["{VNET}"]\n'
        everything = ACCEPT.replace(f'"{VNET}"', '"*"')
        code, report = self.scan('version = 1\nfail_on = "medium"' + deny + everything)
        self.assertEqual((code, [m["rule"] for m in report["policy"]["denied"]]), (2, ["never"]))
        code, _ = self.scan('version = 1\nfail_on = "high"' + everything, "--fail-on-destructive")
        self.assertEqual(code, 2)
        plan = json.loads(RENAME.read_text(encoding="utf-8")) | {"complete": False}
        code, _ = self.scan('version = 1\nfail_on = "high"' + everything, plan=plan)
        self.assertEqual(code, 3)

    def test_flag_never_weakens_the_file(self):
        policy = 'version = 1\nfail_on = "medium"' + ACCEPT
        self.assertEqual(self.scan(policy, "--fail-on", "high")[1]["policy"]["fail_on"], "medium")
        policy = 'version = 1\nfail_on = "high"' + ACCEPT
        self.assertEqual(self.scan(policy, "--fail-on", "medium")[1]["policy"]["fail_on"], "medium")

    def test_deny_conditions_must_all_match(self):
        for conditions, code in (
            ('types = ["azurerm_virtual_*"]', 2),
            ('types = ["azurerm_virtual_*"]\noperations = ["replace"]', 2),
            ('types = ["azurerm_virtual_*"]\noperations = ["delete"]', 0),
            ('addresses = ["azurerm_subnet.lab[*]"]', 2),
            ('addresses = ["azurerm_subnet.lab"]', 0),
            ('addresses = ["azurerm.virtual.network.lab"]', 0),
        ):
            with self.subTest(conditions=conditions):
                policy = f'version = 1\n[[deny]]\nname = "n"\n{conditions}'
                self.assertEqual(self.scan(policy)[0], code)

    def test_report_hides_addresses_by_default(self):
        policy = f'version = 1\n[[deny]]\nname = "n"\naddresses = ["{VNET}"]'
        self.assertNotIn(VNET, json.dumps(self.scan(policy)[1]))
        self.assertIn(VNET, json.dumps(self.scan(policy, "--include-addresses")[1]["policy"]))

    def test_invalid_policies_are_rejected(self):
        deny = 'version = 1\n[[deny]]\nname = "n"\n'
        for policy in (
            "", "version = 1", 'version = 2\nfail_on = "high"', 'version = true\nfail_on = "high"',
            'version = 1\nfail_on = "low"', 'version = 1\nfail_on = ["high"]',
            'version = 1\nfail-on = "high"', "not toml", deny, deny + "types = []",
            deny + 'operations = ["destroy"]', deny + 'typos = ["x"]', deny + 'types = "x"',
            deny + 'types = ["*a*a*a*a*a*"]', "version = 1\ndeny = [1]", "version = 1\ndeny = 1",
            'version = 1\nfail_on = "high"' + ACCEPT.replace("expires = 2026-12-31", ""),
            'version = 1\nfail_on = "high"' + ACCEPT.replace("2026-12-31", '"2026-12-31"'),
            'version = 1\nfail_on = "high"' + ACCEPT.replace("2026-12-31", "2026-12-31T00:00:00Z"),
            'version = 1\nfail_on = "high"' + ACCEPT.replace('"planned"', '" "'),
            'version = 1\nfail_on = "high"' + ACCEPT.replace('operations = ["replace"]', ""),
        ):
            with self.subTest(policy=policy):
                code, error = self.scan(policy)
                self.assertEqual(code, 3)
                self.assertTrue(error.startswith("AndesOps: "))

    def test_missing_file_and_wrong_encoding(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "p.toml"
            with self.assertRaises(PolicyError):
                load_policy(path)
            path.write_bytes(b"\xff\xfe")
            with self.assertRaises(PolicyError):
                load_policy(path)

    def test_published_example_is_valid(self):
        policy = load_policy(ROOT / "examples" / "andesops.toml")
        self.assertEqual((len(policy.critical), len(policy.deny), len(policy.accept)), (1, 1, 1))

    def test_deny_and_critical_follow_a_move_but_exceptions_do_not(self):
        plan = json.loads(RENAME.read_text(encoding="utf-8"))
        change = next(c for c in plan["resource_changes"] if c["address"] == VNET)
        change["previous_address"] = "module.production.azurerm_virtual_network.lab"
        rule = 'name = "p"\naddresses = ["module.production.*"]\n'
        code, report = self.scan(f"version = 1\n[[deny]]\n{rule}", plan=plan)
        self.assertEqual((code, len(report["policy"]["denied"])), (2, 1))
        code, report = self.scan(f"version = 1\n[[critical]]\n{rule}", plan=plan)
        self.assertEqual(len(report["policy"]["critical"]), 1)
        accept = ACCEPT.replace(f'["{VNET}", \'azurerm_subnet.lab["app"]\']', '["module.*"]')
        code, report = self.scan('version = 1\nfail_on = "high"' + accept, plan=plan)
        self.assertEqual((code, report["policy"]["accepted"]), (2, []))

    def test_plan_date(self):
        self.assertEqual(plan_date("2026-12-31T02:06:20Z"), date(2026, 12, 31))
        self.assertIsNone(plan_date(None))
        self.assertEqual(parse_policy({"version": 1, "fail_on": "high"}).accept, ())


def plan(changes, links=()):
    """changes: address -> (action, after); links: (dependent, dependency) addresses."""
    return {
        "format_version": "1.2", "complete": True,
        "resource_changes": [
            {"address": address, "mode": "managed", "change": {
                "actions": action.split("+"), "before": {"x": 1, "tags": {}}, "after": after}}
            for address, (action, after) in changes.items()],
        "configuration": {"root_module": {"resources": [
            {"address": address, "mode": "managed", "type": address.split(".")[0],
             "name": address.split(".")[1],
             "expressions": {"x": {"references": [b for a, b in links if a == address]}}}
            for address in changes]}},
    }


class CriticalTests(unittest.TestCase):
    CRITICAL = 'version = 1\n[[critical]]\nname = "Shop"\naddresses = ["*.shop"]\n'
    scan = PolicyTests.scan

    def levels(self, changes, links=()):
        _, report = self.scan(self.CRITICAL, "--include-addresses", plan=plan(changes, links))
        return {item["address"]: (item["attention"], [
            s["attention"] for s in item["signals"] if s["rule_id"] == "AO-RISK-009"])
            for item in report["risk_assessment"]["changes"]}

    def test_attention_of_a_critical_resource(self):
        changed, tags = {"x": 2, "tags": {}}, {"x": 1, "tags": {"a": "b"}}
        for address, action, after, expected in (
            ("t.shop", "update", changed, ("medium", ["medium"])),
            ("t.other", "update", changed, ("low", [])),
            ("t.shop", "update", tags, ("low", [])),
            ("t.shop", "create", changed, ("low", [])),
            ("t.shop", "delete", None, ("high", ["high"])),
            ("t.shop", "forget", None, ("high", ["high"])),
            ("t.other", "delete", None, ("medium", [])),
            ("azurerm_route_table.shop", "update", changed, ("high", ["high"])),
            ("azurerm_storage_account.shop", "delete", None, ("high", ["high"])),
        ):
            with self.subTest(address=address, action=action, after=after):
                self.assertEqual(self.levels({address: (action, after)})[address], expected)

    def test_changes_that_a_critical_resource_depends_on(self):
        changed, links = {"x": 2, "tags": {}}, [("t.shop", "t.net")]
        unchanged = ("no-op", {"x": 1, "tags": {}})
        found = self.levels({"t.net": ("update", changed), "t.shop": unchanged}, links)
        self.assertEqual(found, {"t.net": ("medium", ["medium"])})
        found = self.levels({"t.net": ("delete+create", changed), "t.shop": unchanged}, links)
        self.assertEqual(found, {"t.net": ("high", ["high"])})
        found = self.levels({"t.net": ("delete", None), "t.shop": ("delete", None)}, links)
        self.assertEqual(found["t.net"], ("medium", []))
        # A plain update stays medium even if other resources depend on the critical one.
        found = self.levels({"t.shop": ("update", changed), "t.app": unchanged},
                            [("t.app", "t.shop")])
        self.assertEqual(found, {"t.shop": ("medium", ["medium"])})

    def acts(self, changes, links):
        raw = plan(changes, links)
        _, report = self.scan(self.CRITICAL, "--include-addresses", plan=raw)
        return {item["address"].removeprefix("azurerm_"): [
            (s["attention"], s["reason"]) for s in item["signals"]
            if s["rule_id"] == "AO-RISK-009"] for item in report["risk_assessment"]["changes"]}

    def test_controls_that_act_on_a_critical_resource(self):
        changed, same = ("update", {"x": 2, "tags": {}}), ("no-op", {"x": 1, "tags": {}})
        rule, group = "azurerm_network_security_rule.r", "azurerm_network_security_group.g"
        other, join = ("azurerm_network_security_rule.o",
                       "azurerm_subnet_network_security_group_association.j")
        subnet, free = "azurerm_subnet.shop", "azurerm_subnet.free"
        links = [(rule, group), (other, group), (join, group), (join, subnet)]
        base = {rule: same, other: same, group: same, join: same, subnet: same, free: same}
        note = [("medium", "It acts on 1 resource that is marked as critical.")]
        for address in (rule, group, join):
            with self.subTest(address=address):
                self.assertEqual(self.acts(base | {address: changed}, links),
                                 {address.removeprefix("azurerm_"): note})
        # A new rule can block traffic of what exists, but not of what is created with it.
        self.assertEqual(self.acts(base | {rule: ("create", {"x": 1})}, links),
                         {"network_security_rule.r": note})
        found = self.acts(base | {rule: ("create", {"x": 1}), subnet: ("create", {"x": 1})}, links)
        self.assertEqual(found["network_security_rule.r"], [])
        # Without the association, or with another subnet, nothing critical is reached.
        self.assertEqual(self.acts(base | {rule: changed}, links[:2]),
                         {"network_security_rule.r": []})
        self.assertEqual(self.acts(base | {rule: changed}, [*links[:3], (join, free)]),
                         {"network_security_rule.r": []})

    def test_a_control_does_not_act_on_other_controls(self):
        changed, same = ("update", {"x": 2, "tags": {}}), ("no-op", {"x": 1, "tags": {}})
        rule, sibling = "azurerm_mssql_firewall_rule.r", "azurerm_mssql_firewall_rule.shop"
        server, database = "azurerm_mssql_server.s", "azurerm_mssql_database.shop"
        links = [(rule, server), (sibling, server), (database, server)]
        found = self.acts({rule: changed, sibling: same, server: same, database: same}, links)
        self.assertEqual(found, {"mssql_firewall_rule.r": [
            ("medium", "It acts on 1 resource that is marked as critical.")]})

    def reached(self, changed, links):
        """Whether an update of a resource acts on a critical one, in a small network."""
        same = ("no-op", {"x": 1, "tags": {}})
        links = [tuple(f"azurerm_{name}" for name in link) for link in links]
        base = {name: same for link in links for name in link}
        found = self.acts(base | {f"azurerm_{changed}": ("update", {"x": 2, "tags": {}})}, links)
        return bool(found[changed])

    def test_dns(self):
        link = "private_dns_zone_virtual_network_link.l"
        links = [("private_dns_a_record.api", "private_dns_zone.z"), (link, "private_dns_zone.z"),
                 (link, "virtual_network.v"), ("subnet.shop", "virtual_network.v")]
        self.assertTrue(self.reached(link, links))
        self.assertTrue(self.reached("private_dns_zone.z", links))
        # One record does not change everything in the network, only what it leads to.
        self.assertFalse(self.reached("private_dns_a_record.api", links))
        for target, expected in (("public_ip.shop", True), ("public_ip.other", False)):
            self.assertEqual(self.reached("dns_a_record.api", [
                ("dns_a_record.api", "dns_zone.z"), ("dns_a_record.api", target)]), expected)
        self.assertTrue(self.reached("dns_a_record.api", [("dns_a_record.api", "dns_zone.shop")]))
        zone = [("dns_a_record.shop", "dns_zone.z"), ("dns_a_record.api", "dns_zone.z")]
        self.assertTrue(self.reached("dns_zone.z", zone))
        self.assertFalse(self.reached("dns_a_record.api", zone))

    def test_peerings(self):
        near, far = "virtual_network_peering.near", "virtual_network_peering.far"
        links = [(near, "virtual_network.a"), (near, "virtual_network.b"),
                 (far, "virtual_network.c"), (far, "virtual_network.a"),
                 ("subnet.shop", "virtual_network.b")]
        self.assertTrue(self.reached(near, links))
        # A peering is not transitive, and changing a network does not change its peerings.
        self.assertFalse(self.reached(far, links))
        self.assertFalse(self.reached("virtual_network.a", links))

    def test_load_balancers(self):
        rule, probe, pool = "lb_rule.r", "lb_probe.p", "lb_backend_address_pool.b"
        join = "network_interface_backend_address_pool_association.j"
        links = [(rule, "lb.l"), (rule, pool), (rule, probe), (probe, "lb.l"), (pool, "lb.l"),
                 (join, pool), (join, "network_interface.n"),
                 ("linux_virtual_machine.shop", "network_interface.n"),
                 ("lb_rule.other", "lb.l"), ("lb_rule.other", "lb_backend_address_pool.empty")]
        for changed in (rule, probe, pool, join, "lb.l"):
            with self.subTest(changed=changed):
                self.assertTrue(self.reached(changed, links))
        self.assertFalse(self.reached("lb_rule.other", links))
        self.assertFalse(self.reached("lb_backend_address_pool.empty", links))
        self.assertTrue(self.reached(rule, [(rule, "lb.shop")]))

    def test_services_that_lead_to_others(self):
        for pointer in ("private_endpoint.e", "traffic_manager_azure_endpoint.e",
                        "cdn_frontdoor_origin.e"):
            with self.subTest(pointer=pointer):
                self.assertTrue(self.reached(pointer, [(pointer, "linux_web_app.shop")]))
                # It does not act on what else uses that service.
                self.assertFalse(self.reached(pointer, [
                    (pointer, "mssql_server.s"), ("mssql_database.shop", "mssql_server.s")]))
        self.assertFalse(self.reached("private_endpoint.e", [("private_endpoint.e",
                                                              "subnet.shop")]))
        route, group = "cdn_frontdoor_route.r", "cdn_frontdoor_origin_group.g"
        self.assertTrue(self.reached(route, [(route, group), ("cdn_frontdoor_origin.o", group),
                                             ("cdn_frontdoor_origin.o", "linux_web_app.shop")]))

    def test_identities(self):
        same, changed = ("no-op", {"x": 1, "tags": {}}), ("create", {"x": 1})
        for control, target, expected in (
            ("azuread_group_member.m", "azuread_group.shop", True),
            ("azuread_application_password.p", "azuread_application.shop", True),
            ("azuread_group_member.m", "azuread_group.other", False),
            ("azapi_update_resource.u", "azurerm_mssql_database.shop", True),
            ("azapi_resource_action.a", "azurerm_mssql_database.shop", True),
        ):
            with self.subTest(control=control, target=target):
                found = self.acts({control: changed, target: same}, [(control, target)])
                self.assertEqual(bool(found[control]), expected)

    def test_a_plan_too_large_to_follow_says_so(self):
        changes = {"azurerm_route.r": ("update", {"x": 2, "tags": {}}),
                   "azurerm_route_table.t": ("no-op", {"x": 1, "tags": {}}),
                   "t.shop": ("no-op", {"x": 1, "tags": {}})}
        with patch("andesops.review.reach.MAX_STEPS", 0):
            found = self.acts(changes, [("azurerm_route.r", "azurerm_route_table.t")])
        self.assertIn("too large to check", found["route.r"][0][1])

    def test_control_types_exist_in_the_provider(self):
        types = set((ROOT / "tests/fixtures/azurerm/types.txt").read_text(encoding="utf-8").split())
        entra = set((ROOT / "tests/fixtures/azuread-types.txt").read_text(encoding="utf-8").split())
        used = {name for table in (reach.PARTS, reach.JOINS, reach.MEMBERS)
                for kind, targets in table.items() for name in (kind, *targets)}
        used |= reach.POINTERS | reach._NOT_POINTED
        used -= {"azapi_update_resource", "azapi_resource_action"}
        known = types | {f"azurerm_{name}" for name in types} | entra
        self.assertEqual(used - known, set())

    def test_a_policy_without_blocking_rules_is_advisory(self):
        changes = plan({"t.shop": ("delete", None)})
        code, report = self.scan(self.CRITICAL, plan=changes)
        self.assertEqual((code, report["decision"]), (0, "advisory"))
        self.assertEqual(report["policy"]["unmatched_critical"], [])
        code, _ = self.scan(self.CRITICAL, "--fail-on", "high", plan=changes)
        self.assertEqual(code, 2)

    def test_a_pattern_without_resources_is_reported(self):
        _, report = self.scan(self.CRITICAL)
        self.assertEqual(report["policy"]["unmatched_critical"], ["Shop"])
        for render in (text.render, markdown.render):
            self.assertIn("matches no resource in this plan", render(report))

    def test_critical_rules_have_no_operations(self):
        for extra in ('operations = ["delete"]', 'reason = "x"'):
            self.assertEqual(self.scan(self.CRITICAL + extra)[0], 3)
        self.assertEqual(self.scan('version = 1\n[[critical]]\nname = "n"')[0], 3)

if __name__ == "__main__":
    unittest.main()
