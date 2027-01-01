import json
import unittest
from pathlib import Path

from andesops.analysis import analyze
from andesops.rules.azure import resource_types
from andesops.rules.azure.exposure import COLLECTIONS, PORTS
from andesops.rules.checks import weakened
from andesops.terraform.plan import load_plan, parse_plan

FIXTURES = Path(__file__).parent / "fixtures" / "azurerm"
GROUP = "azurerm_firewall_policy_rule_collection_group"


def found(kind, before, after, unknown=None):
    return [(s.rule_id[-3:], s.attention, s.reason) for s in weakened(kind, {
        "before": before, "after": after, "after_unknown": unknown or {}})]


def rules(result):
    return [item[:2] for item in result]


def port(value, **extra):
    return {"direction": "Inbound", "protocol": "Tcp", "access": "Allow", "priority": 100,
            "source_address_prefix": "*", "destination_address_prefix": "*",
            "destination_port_range": value, **extra}


def collection(action, **rule):
    return {"action": action, "rule": [rule]}


def nat(source="*", outside="2222", inside=22, protocol="TCP", action="Dnat"):
    return collection(action, source_addresses=[source], destination_ports=[outside],
                      translated_port=inside, protocols=[protocol])


def traffic(source="*", target="*", ports="*", protocol="Any", action="Allow"):
    return collection(action, source_addresses=[source], destination_addresses=[target],
                      destination_ports=[ports], protocols=[protocol])


class PortTests(unittest.TestCase):
    def test_each_dangerous_port(self):
        for number, name in PORTS.items():
            with self.subTest(port=number):
                self.assertEqual(found("azurerm_network_security_rule", None, port(str(number))), [
                    ("101", "high", f"Opens {name} to the internet or to a very wide range.")])

    def test_web_ports_are_not_dangerous(self):
        for number in ("80", "443", "6443", "8080", "8443"):
            self.assertEqual(found("azurerm_network_security_rule", None, port(number)), [])

    def test_the_sentence_stays_short(self):
        for ports, text in (("5985-5986", "Opens WinRM to"), ("5432-5985", "PostgreSQL to"),
                            ("22-23", "SSH and Telnet to"), ("5900-6380", "VNC, WinRM and Redis"),
                            ("*", "SSH, RDP and 17 more services to")):
            with self.subTest(ports=ports):
                reason = found("azurerm_network_security_rule", None, port(ports))[0][2]
                self.assertIn(text, reason)

    def test_only_what_was_not_open_before(self):
        reason = found("azurerm_network_security_rule", port("22"), port("22-1433"))[0][2]
        self.assertEqual(reason, "Opens Telnet, SQL Server and SMB to the internet or to a "
                                 "very wide range.")
        self.assertEqual(found("azurerm_network_security_rule", port("*"), port("5432")), [])


class FirewallTests(unittest.TestCase):
    def both(self, block, before, after, unknown=None):
        """The same result in a policy and in classic rules."""
        policy = found(GROUP, {block: [before]} if before else {block: []}, {block: [after]},
                       {block: [unknown]} if unknown else {})
        classic = found(f"azurerm_firewall_{block}", before, after, unknown)
        self.assertEqual(policy, classic)
        return rules(policy)

    def test_ports_published_from_the_internet(self):
        closed = nat("203.0.113.4")
        for after, expected in (
            (nat(), [("101", "high")]), (nat(outside="3389", inside=443), [("101", "high")]),
            (nat(protocol="Any", inside=5432), [("101", "high")]),
            (nat(outside="443", inside=8443), []), (nat(protocol="UDP"), []),
            (nat("10.0.0.0/8"), []), (nat(action="Snat"), []),
        ):
            with self.subTest(after=after):
                self.assertEqual(self.both("nat_rule_collection", closed, after), expected)
                self.assertEqual(self.both("nat_rule_collection", None, after), expected)
        self.assertEqual(self.both("nat_rule_collection", nat(), nat()), [])
        # The port of a classic rule is text.
        self.assertEqual(self.both("nat_rule_collection", closed, nat(inside="22")),
                         [("101", "high")])

    def test_rules_that_allow_any_traffic(self):
        closed = traffic("10.0.0.0/8")
        for after, expected in (
            (traffic(), [("121", "high")]), (traffic(ports="1-65535"), [("121", "high")]),
            (traffic("0.0.0.0/0", "0.0.0.0/0", "0-65535", "TCP"), [("121", "high")]),
            (traffic(ports="443"), []), (traffic(target="10.0.0.0/8"), []),
            (traffic("10.0.0.0/8"), []), (traffic(protocol="ICMP"), []),
            (traffic(action="Deny"), []),
        ):
            with self.subTest(after=after):
                self.assertEqual(self.both("network_rule_collection", closed, after), expected)
        self.assertEqual(self.both("network_rule_collection", traffic(), traffic()), [])
        self.assertEqual(self.both("network_rule_collection", traffic(action="Deny"), traffic()),
                         [("121", "high")])

    def test_rules_that_allow_any_website(self):
        for kind, block, name in (
            (GROUP, "application_rule_collection", "destination_fqdns"),
            (GROUP, "application_rule_collection", "destination_urls"),
            ("azurerm_firewall_application_rule_collection", "", "target_fqdns"),
        ):
            def rule(source, site, block=block, name=name):
                value = collection("Allow", source_addresses=[source], **{name: [site]})
                return {block: [value]} if block else value
            with self.subTest(kind=kind, name=name):
                self.assertEqual(rules(found(kind, rule("*", "*.example.com"), rule("*", "*"))),
                                 [("121", "medium")])
                self.assertEqual(found(kind, rule("*", "*"), rule("*", "*")), [])
                self.assertEqual(found(kind, rule("*", "a.com"), rule("*", "*.example.com")), [])
                self.assertEqual(found(kind, None, rule("10.0.0.0/8", "*")), [])

    def test_unknown_values(self):
        for block, rule, name, expected in (
            ("nat_rule_collection", nat("10.0.0.0/8"), "source_addresses", "101"),
            ("network_rule_collection", traffic("10.0.0.0/8"), "source_addresses", "121"),
        ):
            for field, result in ((name, [(expected, "medium")]), ("description", [])):
                with self.subTest(block=block, field=field):
                    self.assertEqual(self.both(block, rule, rule, {"rule": [{field: True}]}),
                                     result)

    def test_malformed_values_are_ignored(self):
        for kind, blocks in COLLECTIONS.items():
            for junk in (None, 1, "x", [], [[{}]], {"a": 1}, [None, 3, "y"]):
                names = [*filter(None, blocks), "rule", "action"]
                found(kind, dict.fromkeys(names, junk), dict.fromkeys(names, junk))
                found(kind, None, {name: [{"action": "Allow", "rule": junk}] for name in names})


class KeyTests(unittest.TestCase):
    def test_losing_a_key_but_not_rotating_it(self):
        def account(key):
            return {"customer_managed_key": [{"key_vault_key_id": key}] if key else []}
        kind = "azurerm_storage_account"
        self.assertEqual(rules(found(kind, account("a/1"), account(None))), [("113", "medium")])
        self.assertEqual(found(kind, account("a/1"), account("a/2")), [])
        self.assertEqual(found(kind, account(None), account("a/1")), [])
        disk = "azurerm_managed_disk"
        self.assertEqual(rules(found(disk, {"disk_encryption_set_id": "x"},
                                     {"disk_encryption_set_id": None})), [("113", "medium")])

    def test_deleting_what_sets_the_key(self):
        def scan(*changes):
            raw = {"format_version": "1.2", "complete": True, "resource_changes": [
                {"address": address, "mode": "managed", "change": {"actions": [action]}}
                for address, action in changes]}
            report = analyze(parse_plan(raw, include_dependencies=True), include_risk=True)
            return {s["rule_id"] for s in report["risk_assessment"]["changes"][0]["signals"]}
        for kind in resource_types.ENCRYPTION_KEYS:
            with self.subTest(kind=kind):
                self.assertIn("AO-AZURE-113", scan((f"{kind}.a", "delete")))
                self.assertNotIn("AO-AZURE-113", scan((f"{kind}.a", "create")))


class RealPlanTests(unittest.TestCase):
    def scan(self, name):
        report = analyze(load_plan(FIXTURES / f"{name}.plan.json", include_dependencies=True),
                         include_risk=True, include_addresses=True)
        return {item["address"].split(".")[0][8:]: sorted(
            (signal["rule_id"][-3:], signal["attention"]) for signal in item["signals"]
            if signal["rule_id"].startswith("AO-AZURE-1"))
            for item in report["risk_assessment"]["changes"]}

    def test_a_plan_that_exposes(self):
        self.assertEqual(self.scan("expose"), {
            "network_security_rule": [("101", "high")],
            "firewall_policy_rule_collection_group": [
                ("101", "high"), ("121", "high"), ("121", "medium")],
            "firewall_network_rule_collection": [("121", "high")],
            "storage_account": [("113", "medium")], "managed_disk": [("113", "medium")],
            "servicebus_namespace_customer_managed_key": [("113", "medium")]})

    def test_the_opposite_plan_is_silent(self):
        self.assertEqual({rule for item in self.scan("protect").values() for rule in item}, set())

    def test_values_never_leave(self):
        for name in ("expose", "protect"):
            text = json.dumps(analyze(load_plan(FIXTURES / f"{name}.plan.json",
                                                include_dependencies=True), include_risk=True))
            for value in ("203.0", "198.51", "10.0.", "vault.azure", "learn.microsoft"):
                self.assertNotIn(value, text)


if __name__ == "__main__":
    unittest.main()
