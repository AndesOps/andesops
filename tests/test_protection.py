import unittest
from pathlib import Path

from andesops.analysis import analyze
from andesops.rules.azure import protection
from andesops.rules.azure.protection import COMPARISONS
from andesops.rules.checks import weakened
from andesops.terraform.plan import load_plan

FIXTURES = Path(__file__).parent / "fixtures" / "azurerm"
LEVELS = {
    "high_availability.mode": ("SameZone", "ZoneRedundant"),
    "high_availability_mode": ("Disabled", "ZoneRedundantPreferred"),
    "read_write_pool.high_availability_mode": ("AnyZone", "ZoneRedundant"),
    "backup.tier": ("Continuous7Days", "Continuous30Days"),
    "soft_delete": ("Off", "On"), "mode": ("Detection", "Prevention"),
    "policy_settings.mode": ("Detection", "Prevention"),
    "threat_intel_mode": ("Alert", "Deny"), "threat_intelligence_mode": ("Off", "Alert"),
    "intrusion_detection.mode": ("Alert", "Deny"),
    "immutability": ("Disabled", "Unlocked"), "immutability_policy.state": ("Unlocked", "Locked"),
    "default_outbound_access_enabled": (True, False), "secret": (False, True),
}


def nest(path, value):
    for number, name in enumerate(reversed(path.split("."))):
        value = {name: value if number == 0 else [value]}
    return value


def found(kind, before, after, unknown=None):
    return [(signal.rule_id[-3:], signal.attention) for signal in weakened(f"azurerm_{kind}", {
        "before": before, "after": after, "after_unknown": unknown or {}})]


def example(rule):
    """A lower and a higher value for each kind of comparison."""
    if rule.path == "encryption_key_source":
        return "Microsoft.NetApp", "Microsoft.KeyVault"
    if rule.path in LEVELS:
        return LEVELS[rule.path]
    return {
        protection._DAYS: (7, 30), protection._FOREVER: (7, 30),
        protection._ISO: ("P1W", "P1M"), protection._fewer_copies: ("LRS", "GZRS"),
        protection._fewer_zones: (["1", "2"], ["1", "2", "3"]),
        protection._missing: ("eastus", "West US"), protection._gone: ("", "/workspace"),
    }[rule.loses]


class ComparisonTableTests(unittest.TestCase):
    def test_every_comparison_in_every_type(self):
        for rule in COMPARISONS:
            low, high = example(rule)
            for kind in rule.kinds:
                with self.subTest(kind=kind, path=rule.path):
                    def reasons(before, after, unknown=None, kind=kind, path=rule.path):
                        return [(s.rule_id, s.attention, s.reason) for s in weakened(kind, {
                            "before": None if before is None else nest(path, before),
                            "after": nest(path, after),
                            "after_unknown": nest(path, True) if unknown else {}})
                            # The kind of a disk also decides its speed.
                            if s.rule_id != "AO-AZURE-119"]
                    expected = (rule.rule_id, rule.attention, rule.reason)
                    self.assertEqual(reasons(high, low), [expected])
                    self.assertEqual(reasons(high, high), [])
                    if rule.loses is not protection._missing:
                        self.assertEqual(reasons(low, high), [])
                    self.assertEqual(reasons(None, low), [])
                    self.assertIn("cannot be determined", reasons(high, None, unknown=True)[0][2])
                    unset = reasons(high, None)
                    if rule.unset == "lost":
                        self.assertEqual(unset, [expected])
                    elif rule.unset == "unclear":
                        self.assertIn("cannot be determined", unset[0][2])
                    else:
                        self.assertEqual(unset, [])


class DetailTests(unittest.TestCase):
    def test_zero_can_mean_forever(self):
        def audit(days):
            return {"retention_in_days": days}
        kind = "mssql_server_extended_auditing_policy"
        self.assertEqual(found(kind, audit(90), audit(0)), [])
        self.assertEqual(found(kind, audit(0), audit(90)), [("114", "medium")])
        self.assertEqual(found("log_analytics_workspace", audit(90), audit(30)),
                         [("114", "medium")])

    def test_durations(self):
        for text, days in (("P1W", 7), ("P7D", 7), ("P1Y", 365), ("PT24H", 1), ("PT0S", 0),
                           ("P1Y2M", 425), ("P", None), ("PT", None), ("1W", None), (7, None)):
            self.assertEqual(protection._duration(text), days, text)

    def test_copies(self):
        for before, after, lost in (
            ("GRS", "LRS", True), ("RAGRS", "GRS", True), ("GRS", "ZRS", True),
            ("LRS", "GRS", False), ("ZRS", "GZRS", False), ("GRS", "RAGZRS", False),
        ):
            with self.subTest(before=before, after=after):
                self.assertEqual(
                    found("storage_account", {"account_replication_type": before},
                          {"account_replication_type": after}), [("115", "medium")] * lost)
        disk = [{"os_disk": [{"storage_account_type": name}]}
                for name in ("StandardSSD_ZRS", "Premium_LRS")]
        self.assertEqual(found("linux_virtual_machine", *disk), [("115", "medium")])
        # A slower disk, but with more copies.
        self.assertEqual(found("linux_virtual_machine", *reversed(disk)), [("119", "medium")])

    def test_leaving_one_zone_is_not_a_loss_of_redundancy(self):
        self.assertEqual(found("public_ip", {"zones": ["1"]}, {"zones": []}), [])
        self.assertEqual(found("public_ip", {"zones": ["1", "2"]}, {"zones": []}),
                         [("115", "medium")])

    def test_regions(self):
        def regions(*names):
            return {"geo_location": [{"location": name} for name in names]}
        self.assertEqual(found("cosmosdb_account", regions("East US", "westus"),
                               regions("eastus", "West US", "centralus")), [])
        self.assertEqual(found("cosmosdb_account", regions("eastus", "westus"),
                               regions("eastus")), [("115", "medium")])

    def test_alerts_depend_on_their_severity(self):
        for kind, severity, expected in (
            ("monitor_metric_alert", 0, "high"), ("monitor_metric_alert", 3, "medium"),
            ("monitor_smart_detector_alert_rule", "Sev1", "high"),
            ("monitor_smart_detector_alert_rule", "Sev2", "medium"),
        ):
            before = {"enabled": True, "severity": severity}
            self.assertEqual(found(kind, before, before | {"enabled": False}), [("116", expected)])
            self.assertEqual(found(kind, before | {"enabled": False}, before), [])

    def test_diagnostic_logs(self):
        def logs(*categories, group=None):
            return {"enabled_log": [{"category": name, "category_group": None}
                                    for name in categories]
                    + ([{"category": None, "category_group": group}] if group else [])}
        kind = "monitor_diagnostic_setting"
        self.assertEqual(found(kind, logs("A", "B"), logs("B")), [("116", "medium")])
        self.assertEqual(found(kind, logs("A"), logs("A", "B")), [])
        self.assertEqual(found(kind, logs("A", "B"), logs(group="allLogs")), [])
        self.assertEqual(found(kind, logs(group="allLogs"), logs(group="audit")),
                         [("116", "medium")])

    def test_application_gateway_firewall(self):
        def gateway(mode=None, policy=None, enabled=True):
            return {"firewall_policy_id": policy, "waf_configuration": [
                {"enabled": enabled, "firewall_mode": mode}] if mode else []}
        lost = [("117", "high")]
        for before, after, expected in (
            (gateway("Prevention"), gateway("Detection"), lost),
            (gateway("Prevention"), gateway("Prevention", enabled=False), lost),
            (gateway("Detection"), gateway(), lost),
            (gateway(policy="/p"), gateway(), lost),
            (gateway("Prevention"), gateway(policy="/p"), []),
            (gateway("Detection"), gateway("Prevention"), []),
            (gateway(), gateway(), []),
        ):
            with self.subTest(before=before, after=after):
                self.assertEqual(found("application_gateway", before, after), expected)
        self.assertEqual(found("application_gateway", gateway("Prevention"), gateway(),
                               {"firewall_policy_id": True}), [("117", "medium")])

    def test_sign_in(self):
        old = {"auth_settings": [{"enabled": True}], "auth_settings_v2": []}
        new = {"auth_settings": [], "auth_settings_v2": [{"auth_enabled": True}]}
        none = {"auth_settings": [], "auth_settings_v2": []}
        self.assertEqual(found("linux_web_app", old, new), [])
        self.assertEqual(found("linux_web_app", new, none), [("117", "high")])
        self.assertEqual(found("linux_web_app", none, new), [])

    def test_removed_block_turns_its_protection_off(self):
        self.assertEqual(
            found("storage_account", {"blob_properties": [{"versioning_enabled": True}]},
                  {"blob_properties": []}), [("114", "medium")])
        self.assertEqual(
            found("virtual_network", {"ddos_protection_plan": [{"id": "/p", "enable": True}]},
                  {"ddos_protection_plan": []}), [("117", "medium")])


class RealPlanTests(unittest.TestCase):
    """Plans made with Terraform 1.10.5 and azurerm 5.16.0 over a fabricated state."""

    def rules(self, name):
        plan = load_plan(FIXTURES / f"{name}.plan.json", include_dependencies=True)
        report = analyze(plan, include_risk=True, include_addresses=True)
        found = {item["address"].split(".")[0][8:]: sorted({
            signal["rule_id"][-3:] for signal in item["signals"]
            if signal["rule_id"].startswith("AO-AZURE-1")})
            for item in report["risk_assessment"]["changes"]}
        return {kind: rules for kind, rules in found.items() if rules}

    def test_reducing_every_resource(self):
        self.assertEqual(self.rules("reduce"), {
            "backup_policy_vm": ["114"], "firewall_policy": ["117"], "linux_web_app": ["117"],
            "log_analytics_workspace": ["114"], "monitor_diagnostic_setting": ["116"],
            "monitor_metric_alert": ["116"], "mssql_database": ["114", "115"],
            "mssql_server_extended_auditing_policy": ["116"],
            "postgresql_flexible_server": ["114", "115"], "public_ip": ["115"],
            "recovery_services_vault": ["117"], "storage_account": ["114", "115"],
            "web_application_firewall_policy": ["117"]})

    def test_restoring_every_resource_is_silent(self):
        self.assertEqual(self.rules("restore"), {})


if __name__ == "__main__":
    unittest.main()
