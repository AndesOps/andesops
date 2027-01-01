import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from andesops.analysis import analyze
from andesops.cli import main
from andesops.terraform.plan import parse_plan

FIXTURES = Path(__file__).parent / "fixtures"
REAL = FIXTURES / "terraform-modules" / "change.plan.json"
REPLACE = ["delete", "create"]


def plan(actions, links=(), declared=None, values=None):
    """Build a plan; links are (dependent, dependency) pairs of resource names."""
    declared = actions if declared is None else declared
    return {
        "format_version": "1.2", "complete": True,
        "resource_changes": [
            {"address": f"t.{name}", "mode": "managed",
             "change": {"actions": action, **(values or {}).get(name, {})}}
            for name, action in actions.items()],
        "configuration": {"root_module": {"resources": [
            {"address": f"t.{name}", "mode": "managed", "type": "t", "name": name,
             "expressions": {"x": {"references": [f"t.{b}" for a, b in links if a == name]}}}
            for name in declared]}},
    }


def risk(data):
    parsed = parse_plan(data, include_dependencies=True)
    return analyze(parsed, include_risk=True, include_addresses=True)["risk_assessment"]


def rules(data):
    return {item["address"][2:]: (item["attention"], item["signals"][0]["rule_id"])
            for item in risk(data)["changes"]}


def run(*args):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        code = main(["scan", *args])
    return code, out.getvalue()


class RiskTests(unittest.TestCase):
    def test_replacement_with_dependents_is_high_and_counts_them(self):
        result = risk(plan({"net": REPLACE, "sub": ["no-op"], "vm": ["no-op"]},
                           [("sub", "net"), ("vm", "sub")]))
        item = result["changes"][0]
        self.assertEqual((item["attention"], item["signals"][0]["rule_id"]), ("high", "AO-RISK-001"))
        self.assertEqual((item["direct_dependents"], item["total_dependents"]), (1, 2))
        self.assertIn("2 resources depend on it", item["signals"][0]["reason"])
        self.assertEqual(result["overall_attention"], "high")
        self.assertEqual(len(result["changes"]), 1)

    def test_dependents_that_are_also_deleted_do_not_count(self):
        data = plan({"net": ["delete"], "sub": ["delete"]}, [("sub", "net")])
        self.assertEqual(rules(data)["net"], ("medium", "AO-RISK-003"))

    def test_removed_declaration_is_undetermined_and_high(self):
        result = risk(plan({"old": ["delete"]}, declared=[]))
        self.assertEqual(result["changes"][0]["signals"][0]["rule_id"], "AO-RISK-002")
        self.assertIsNone(result["changes"][0]["total_dependents"])

    def test_other_operations(self):
        data = plan({"a": ["update"], "b": ["update"], "c": ["create"], "d": ["forget"],
                     "e": ["no-op"]}, [("e", "a")])
        self.assertEqual(rules(data), {
            "a": ("medium", "AO-RISK-005"), "b": ("low", "AO-RISK-006"),
            "c": ("low", "AO-RISK-008"), "d": ("medium", "AO-RISK-004")})

    def test_unmapped_update_is_not_low(self):
        self.assertEqual(rules(plan({"a": ["update"]}, declared=[])),
                         {"a": ("medium", "AO-RISK-005")})

    def test_tag_only_update_is_low_despite_dependents(self):
        def level(before, after, unknown=None):
            change = {"before": before, "after": after, "after_unknown": unknown or {}}
            return rules(plan({"a": ["update"], "b": ["no-op"]}, [("b", "a")],
                              values={"a": change}))["a"][1]
        self.assertEqual(level({"tags": {"a": "1"}, "n": 1}, {"tags": {"a": "2"}, "n": 1}),
                         "AO-RISK-007")
        self.assertEqual(level({"tags": {}, "n": 1}, {"tags": {"a": "2"}, "n": 2}),
                         "AO-RISK-005")
        self.assertEqual(level({"tags": {}, "n": 1}, {"tags": {"a": "2"}}, {"n": True}),
                         "AO-RISK-005")
        self.assertEqual(level({"n": 1}, {"n": 1}), "AO-RISK-005")

    def test_no_changes_need_no_attention(self):
        self.assertEqual(risk(plan({"a": ["no-op"]}))["overall_attention"], "none")

    def test_budgets_never_lower_attention(self):
        data = plan({"a": REPLACE, "b": REPLACE, "c": ["no-op"]}, [("c", "a"), ("c", "b")])
        for name in ("review.impact.MAX_IMPACT_SEEDS", "review.impact.MAX_IMPACT_PAIRS",
                     "review.impact.MAX_TRAVERSAL_STEPS",
                     "terraform.dependencies.MAX_REFERENCE_ENTRIES"):
            for limit in (0, 1):
                with self.subTest(name=name, limit=limit), patch(f"andesops.{name}", limit):
                    self.assertEqual({level for level, _ in rules(data).values()}, {"high"})

    def test_real_plan_orders_the_base_resource_first(self):
        result = risk(json.loads(REAL.read_text(encoding="utf-8")))
        self.assertEqual(result["changes"][0]["address"], "terraform_data.base")
        self.assertEqual(result["changes"][0]["total_dependents"], 15)
        self.assertEqual(result["overall_attention"], "medium")


class RiskCliTests(unittest.TestCase):
    def test_gates_and_exit_codes(self):
        for args, expected, decision in (
            ([], 0, "advisory"), (["--fail-on", "high"], 0, "policy_passed"),
            (["--fail-on", "medium"], 2, "blocked_by_policy"),
        ):
            with self.subTest(args=args):
                code, out = run("--plan", str(REAL), "--risk", *args)
                self.assertEqual((code, json.loads(out)["decision"]), (expected, decision))

    def test_default_report_is_unchanged(self):
        self.assertNotIn("risk_assessment", json.loads(run("--plan", str(REAL))[1]))

    def test_incomplete_plan_stays_indeterminate(self):
        data = plan({"a": REPLACE}, declared=[])
        data["complete"] = False
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            code, out = run("--plan", str(path), "--fail-on", "high", "--format", "text")
        self.assertEqual(code, 3)
        self.assertIn("INDETERMINATE", out)

    def test_text_redacts_addresses_unless_requested(self):
        self.assertNotIn("terraform_data", run("--plan", str(REAL), "--format", "text")[1])
        shown = run("--plan", str(REAL), "--format", "text", "--include-addresses")[1]
        self.assertIn("terraform_data.base: update", shown)

    def test_values_never_reach_the_report(self):
        data = plan({"a": ["update"]}, values={"a": {
            "before": {"password": "HIDDEN_1"}, "after": {"password": "HIDDEN_2"}}})
        self.assertNotIn("HIDDEN", json.dumps(risk(data)))
        self.assertNotIn("password", json.dumps(risk(data)))


if __name__ == "__main__":
    unittest.main()
