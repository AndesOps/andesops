import json
import unittest
from pathlib import Path

from andesops.analysis import analyze
from andesops.rules.azure import capacity
from andesops.rules.azure.capacity import COMPARISONS
from andesops.rules.checks import weakened
from andesops.terraform.plan import load_plan

FIXTURES = Path(__file__).parent / "fixtures" / "azurerm"
# A lower and a higher value for each path that is not a plain number.
NAMES = {
    "size": ("Standard_D2s_v5", "Standard_D4s_v5"),
    "vm_size": ("Standard_D2s_v5", "Standard_D4s_v5"),
    "default_node_pool.vm_size": ("Standard_D2s_v5", "Standard_D4s_v5"),
    "compute_tier": ("M10", "M40"), "storage_tier": ("P10", "P30"),
    "sku_tier": ("Standard", "Premium"), "storage_account_type": ("Standard_LRS", "Premium_LRS"),
    "os_disk.storage_account_type": ("Standard_LRS", "Premium_LRS"),
    ("virtual_machine_scale_set", "sku.name"): ("Standard_D2s_v5", "Standard_D4s_v5"),
    ("linux_virtual_machine_scale_set", "sku"): ("Standard_D2s_v5", "Standard_D4s_v5"),
    ("windows_virtual_machine_scale_set", "sku"): ("Standard_D2s_v5", "Standard_D4s_v5"),
    ("iothub", "sku.name"): ("S1", "S2"), ("fabric_capacity", "sku.name"): ("F2", "F64"),
    ("virtual_network_gateway", "sku"): ("VpnGw1AZ", "VpnGw2AZ"),
    ("mysql_flexible_server", "sku_name"): ("GP_Standard_D2ds_v4", "GP_Standard_D4ds_v4"),
    ("postgresql_flexible_server", "sku_name"): ("B_Standard_B2ms", "GP_Standard_D2s_v3"),
    ("mssql_database", "sku_name"): ("S1", "S3"), ("synapse_sql_pool", "sku_name"): (
        "DW100c", "DW1000c"),
    ("mssql_managed_instance", "sku_name"): ("GP_Gen5", "BC_Gen5"),
    ("service_plan", "sku_name"): ("B1", "S1"),
    ("api_management", "sku_name"): ("Standard_4", "Premium_1"),
    ("powerbi_embedded", "sku_name"): ("A1", "A4"),
    ("managed_redis", "sku_name"): ("Balanced_B5", "Balanced_B50"),
}


def nest(path, value):
    for number, name in enumerate(reversed(path.split("."))):
        value = {name: value if number == 0 else [value]}
    return value


def found(kind, before, after, unknown=None):
    return [(s.rule_id[-3:], s.reason) for s in weakened(f"azurerm_{kind}", {
        "before": before, "after": after, "after_unknown": unknown or {}})
        if s.rule_id in ("AO-AZURE-119", "AO-AZURE-120")]


def smaller(read, before, after, **options):
    return capacity._smaller(read, **options)([before], [after])


class TableTests(unittest.TestCase):
    def test_every_comparison_in_every_type(self):
        for rule in COMPARISONS:
            for kind in rule.kinds:
                name = kind.removeprefix("azurerm_")
                low, high = NAMES.get((name, rule.path), NAMES.get(rule.path, (2, 4)))
                if rule.path == "sku":
                    low, high = NAMES.get((name, "sku"), (
                        "standard", "premium") if name == "app_configuration" else (
                        "Basic", "Standard"))
                with self.subTest(kind=name, path=rule.path):
                    def reasons(before, after, unknown=None, name=name, path=rule.path):
                        return [text for number, text in found(
                            name, nest(path, before), nest(path, after),
                            nest(path, True) if unknown else {}) if number == "119"]
                    self.assertEqual(reasons(high, low), [rule.reason])
                    self.assertEqual(reasons(low, high), [])
                    self.assertEqual(reasons(high, high), [])
                    self.assertEqual(reasons(high, None), [])
                    self.assertIn("cannot be determined", reasons(high, None, unknown=True)[0])
                    self.assertEqual(found(name, None, nest(rule.path, low)), [])


class SizeTests(unittest.TestCase):
    def test_processors_of_virtual_machines(self):
        for name, cores in (
            ("Standard_D4s_v5", 4), ("Standard_D4_v2", 8), ("Standard_DS3_v2", 4),
            ("Standard_DS14-4_v2", 4), ("Standard_D14", 16), ("Standard_A2_v2", 2),
            ("Standard_A2m_v2", 2), ("Standard_A3", 4), ("Basic_A1", 1), ("Standard_F8s_v2", 8),
            ("Standard_E64-16s_v3", 16), ("Standard_G5", 32), ("Standard_B2ms", 2),
            ("Standard_NC4as_T4_v3", 4), ("Standard_ND96asr_A100_v4", 96),
            ("Standard_M416-208s_v2", 208), ("Standard_DC4s_v2", 4), ("Standard_D2pds_v5", 2),
            ("Standard_DS2_v2_Promo", 2), ("Standard_M96ds_1_v3", 96), ("Standard_HB120rs_v3", 120),
        ):
            with self.subTest(name=name):
                self.assertEqual(capacity._machine(name.lower())[1][0], cores)
        for name in ("Large", "Standard_D99", "D4s_v5", ""):
            self.assertIsNone(capacity._machine(name.lower()))

    def test_virtual_machines(self):
        for before, after, reduced in (
            ("standard_d4s_v3", "standard_d4s_v5", False), ("standard_d4_v2", "standard_d4_v3", True),
            ("standard_d4s_v5", "standard_b4ms", True), ("standard_b4ms", "standard_d4s_v5", False),
            ("standard_d4s_v5", "standard_e8s_v5", False), ("standard_d4s_v5", "special", None),
        ):
            with self.subTest(before=before, after=after):
                self.assertEqual(smaller(capacity._machine, before, after), reduced)

    def test_databases(self):
        for before, after, reduced in (
            ("p1", "s3", True), ("s12", "p1", True), ("s0", "s1", False), ("basic", "s0", False),
            ("gp_gen5_4", "gp_s_gen5_4", False), ("gp_gen5_4", "gp_gen5_2", True),
            ("bc_gen5_4", "gp_gen5_8", True), ("hs_gen5_4", "hs_gen5_2", True),
            ("s3", "gp_gen5_2", None), ("gp_gen5_2", "hs_gen5_2", None),
            ("gp_gen5_2", "elasticpool", None),
        ):
            with self.subTest(before=before, after=after):
                self.assertEqual(smaller(capacity._database, before, after), reduced)

    def test_flexible_servers(self):
        read = capacity._flexible_server
        self.assertTrue(smaller(read, "mo_standard_e4ds_v4", "gp_standard_d4ds_v4"))
        self.assertTrue(smaller(read, "gp_standard_d4s_v3", "gp_standard_d2s_v3"))
        self.assertFalse(smaller(read, "b_standard_b2ms", "gp_standard_d2s_v3"))

    def test_application_plans(self):
        for name, cores in (("P1v2", 1), ("P3v2", 4), ("P0v3", 1), ("P1v3", 2), ("P3v3", 8),
                            ("P5mv3", 32), ("I1", 1), ("I1v2", 2), ("I6v2", 64), ("EP3", 4),
                            ("S3", 4), ("B1", 1), ("P1v4", 2)):
            with self.subTest(name=name):
                self.assertEqual(capacity._app_plan(name.lower())[1][1], cores)
        for before, after, reduced in (
            ("p1v2", "p1v3", False), ("p3v2", "p1v3", True), ("s1", "b1", True),
            ("b1", "f1", True), ("y1", "ep1", False), ("ep1", "y1", True), ("s1", "ep1", None),
        ):
            with self.subTest(before=before, after=after):
                self.assertEqual(smaller(capacity._app_plan, before, after), reduced)

    def test_a_better_tier_can_have_fewer_units(self):
        self.assertEqual(found("api_management", {"sku_name": "Basic_5"},
                               {"sku_name": "Premium_1"}), [])
        self.assertEqual(found("eventhub_namespace", {"sku": "Standard", "capacity": 20},
                               {"sku": "Premium", "capacity": 1}), [])
        self.assertEqual(found("eventhub_namespace", {"sku": "Standard", "capacity": 20},
                               {"sku": "Standard", "capacity": 1}), [("119", capacity._UNITS)])

    def test_gateways(self):
        self.assertFalse(smaller(capacity._gateway, "vpngw2", "vpngw2az"))
        self.assertTrue(smaller(capacity._gateway, "ergw3az", "highperformance"))
        self.assertIsNone(smaller(capacity._gateway, "vpngw2", "ergw1az"))


class DetailTests(unittest.TestCase):
    def test_a_new_size_restarts_a_machine(self):
        restart = ("120", capacity._RESTART)
        for kind, path in capacity.RESTARTED.items():
            low, high = NAMES.get((kind[8:], path)) or NAMES[path]
            with self.subTest(kind=kind):
                self.assertEqual(found(kind[8:], {path: low}, {path: high}), [restart])
                self.assertIn(restart, found(kind[8:], {path: high}, {path: low}))
                self.assertEqual(found(kind[8:], {path: high}, {path: high.lower()}), [])

    def test_redis(self):
        def cache(family, size, tier, shards=None):
            return {"family": family, "capacity": size, "sku_name": tier, "shard_count": shards}
        less = [("119", capacity._SIZE)]
        for before, after, expected in (
            (cache("C", 6, "Standard"), cache("P", 1, "Premium"), less),
            (cache("C", 1, "Standard"), cache("P", 1, "Premium"), []),
            (cache("C", 1, "Standard"), cache("C", 1, "Basic"), less),
            (cache("P", 1, "Premium", 3), cache("P", 1, "Premium", 2), less),
            (cache("P", 1, "Premium"), cache("P", 2, "Premium"), []),
        ):
            with self.subTest(before=before, after=after):
                self.assertEqual(found("redis_cache", before, after), expected)

    def test_elastic_pools(self):
        def pool(tier, size):
            return {"sku": [{"tier": tier, "capacity": size, "name": "x"}]}
        for before, after, expected in (
            (pool("Standard", 200), pool("Standard", 100), "Moves to"),
            (pool("BusinessCritical", 4), pool("GeneralPurpose", 4), "Moves to"),
            (pool("Standard", 200), pool("GeneralPurpose", 4), "cannot be determined"),
        ):
            with self.subTest(before=before, after=after):
                self.assertIn(expected, found("mssql_elasticpool", before, after)[0][1])
        self.assertEqual(found("mssql_elasticpool", pool("Standard", 100),
                               pool("Standard", 200)), [])

    def test_containers(self):
        def app(*containers, replicas=1):
            return {"template": [{"min_replicas": replicas, "container": [
                {"cpu": cpu, "memory": memory} for cpu, memory in containers]}]}
        self.assertEqual(found("container_app", app((1, "2Gi"), (0.5, "1Gi")),
                               app((1, "2Gi"), (0.5, "0.5Gi"))), [("119", capacity._UNITS)])
        self.assertEqual(found("container_app", app((1, "2Gi")), app((2, "2.5Gi"))), [])
        self.assertIn("cannot be determined", found(
            "container_app", app((1, "2Gi"), (1, "2Gi")), app((1, "2Gi")))[0][1])

    def test_no_daily_limit(self):
        def limit(value):
            return {"daily_quota_gb": value}
        self.assertEqual(found("log_analytics_workspace", limit(-1), limit(5)),
                         [("119", capacity._INGESTION)])
        self.assertEqual(found("log_analytics_workspace", limit(5), limit(-1)), [])

    def test_scaling_by_rules_is_not_a_reduction(self):
        self.assertEqual(found("cosmosdb_sql_container", {"throughput": 1000}, {
            "throughput": None, "autoscale_settings": [{"max_throughput": 4000}]}), [])

    def test_real_plans(self):
        for name, expected in (("smaller", True), ("larger", False)):
            with self.subTest(name=name):
                path = FIXTURES / f"{name}.plan.json"
                report = analyze(load_plan(path, include_dependencies=True), include_risk=True,
                                 include_addresses=True)
                changes = report["risk_assessment"]["changes"]
                self.assertEqual(len(changes), len(json.loads(path.read_text(encoding="utf-8"))[
                    "resource_changes"]))
                for item in changes:
                    rules = {signal["rule_id"] for signal in item["signals"]}
                    self.assertEqual("AO-AZURE-119" in rules, expected, item["address"])


if __name__ == "__main__":
    unittest.main()
