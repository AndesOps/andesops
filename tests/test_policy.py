import contextlib
import io
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from andesops.cli import main
from andesops.policy import PolicyError, load_policy, parse_policy, plan_date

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


class PolicyTests(unittest.TestCase):
    def scan(self, policy, *args, plan=None):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "andesops.toml"
            path.write_text(policy)
            source = Path(directory) / "plan.json"
            source.write_text(json.dumps(plan) if plan else RENAME.read_text())
            out, error = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(error):
                code = main(["scan", "--plan", str(source), "--policy", str(path), *args])
        return code, json.loads(out.getvalue()) if out.getvalue() else error.getvalue()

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
        plan = json.loads(RENAME.read_text())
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
        plan = json.loads(RENAME.read_text()) | {"complete": False}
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
        self.assertEqual((len(policy.deny), len(policy.accept)), (1, 1))

    def test_plan_date(self):
        self.assertEqual(plan_date("2026-12-31T02:06:20Z"), date(2026, 12, 31))
        self.assertIsNone(plan_date(None))
        self.assertEqual(parse_policy({"version": 1, "fail_on": "high"}).accept, ())


if __name__ == "__main__":
    unittest.main()
