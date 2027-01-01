import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from andesops.analysis import analyze
from andesops.cli import main
from andesops.terraform.plan import PlanError, load_plan, parse_plan

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic.plan.json"


def fixture():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


class AnalysisTests(unittest.TestCase):
    def test_replacement_is_not_two_independent_changes(self):
        report = analyze(load_plan(FIXTURE))
        self.assertEqual(report["operation_counts"], {"no-op": 1, "replace-delete-first": 1})
        self.assertEqual(report["unknown_value_resources"], 1)
        self.assertEqual(len(report["findings"]), 1)

    def test_create_first(self):
        data = fixture()
        data["resource_changes"][0]["change"]["actions"] = ["create", "delete"]
        self.assertEqual(parse_plan(data).changes[0].operation, "replace-create-first")

    def test_all_basic_actions(self):
        for action in ("no-op", "create", "read", "update", "delete", "forget"):
            with self.subTest(action=action):
                data = fixture()
                data["resource_changes"][0]["change"]["actions"] = [action]
                self.assertEqual(parse_plan(data).changes[0].operation, action)

    def test_empty_complete_plan(self):
        data = {"format_version": "1.2", "complete": True, "resource_changes": []}
        self.assertEqual(analyze(parse_plan(data))["analysis_status"], "complete_within_scope")

    def test_missing_changes_is_indeterminate(self):
        data = {"format_version": "1.2", "complete": True, "planned_values": {}}
        self.assertEqual(analyze(parse_plan(data))["analysis_status"], "incomplete")

    def test_invalid_formats(self):
        for version in ("2.0", "1", "", None, 1):
            with self.subTest(version=version), self.assertRaises(PlanError):
                parse_plan({"format_version": version, "resource_changes": []})

    def test_state_is_not_a_plan(self):
        with self.assertRaises(PlanError):
            parse_plan({"format_version": "1.0", "values": {}})

    def test_unknown_actions_are_indeterminate(self):
        data = fixture()
        data["resource_changes"][0]["change"]["actions"] = ["future-action"]
        self.assertEqual(analyze(parse_plan(data))["analysis_status"], "incomplete")

    def test_unsupported_mode(self):
        data = fixture()
        data["resource_changes"][0]["mode"] = "ephemeral"
        self.assertTrue(parse_plan(data).unsupported)

    def test_bad_actions(self):
        for actions in (None, [], "delete", [2]):
            with self.subTest(actions=actions), self.assertRaises(PlanError):
                data = fixture()
                data["resource_changes"][0]["change"]["actions"] = actions
                parse_plan(data)

    def test_unknown_mask_validation(self):
        data = fixture()
        data["resource_changes"][0]["change"]["after_unknown"] = {"id": "yes"}
        with self.assertRaises(PlanError):
            parse_plan(data)

    def test_incomplete_errored_and_deferred(self):
        for field, value in (("complete", False), ("complete", None),
                             ("errored", True), ("deferred_changes", [{}])):
            with self.subTest(field=field, value=value):
                data = fixture()
                data[field] = value
                self.assertEqual(analyze(parse_plan(data))["analysis_status"], "incomplete")

    def test_moves_are_not_deletions(self):
        data = fixture()
        data["resource_changes"][0]["change"]["actions"] = ["no-op"]
        data["resource_changes"][0]["previous_address"] = "azurerm_subnet.old"
        report = analyze(parse_plan(data))
        self.assertEqual(report["moved_resources"], 1)
        self.assertEqual(report["findings"], [])

    def test_default_report_omits_values_and_addresses(self):
        report = json.dumps(analyze(load_plan(FIXTURE)))
        self.assertNotIn("SYNTHETIC_NOT_A_SECRET", report)
        self.assertNotIn("azurerm_subnet.example", report)
        self.assertIn("azurerm_subnet.example", json.dumps(
            analyze(load_plan(FIXTURE), include_addresses=True)
        ))

    def test_duplicate_and_malformed_json(self):
        for source in ('{"format_version":"1.2","format_version":"1.3"}',
                       '{"invalid":NaN}', '{'):
            with self.subTest(source=source), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "input.json"
                path.write_text(source, encoding="utf-8")
                with self.assertRaises(PlanError):
                    load_plan(path)

    def test_size_limit(self):
        with patch("andesops.terraform.plan.MAX_PLAN_BYTES", 10), self.assertRaises(PlanError):
            load_plan(FIXTURE)

    def test_cli_advisory_and_gate(self):
        for flags, expected in (([], 0), (["--fail-on-destructive"], 2)):
            with self.subTest(flags=flags), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["scan", "--plan", str(FIXTURE), *flags]), expected)
                self.assertEqual(json.loads(out.getvalue())["resource_count"], 2)

    def test_cli_missing_path_does_not_leak_path(self):
        path = "/not-there/sensitive-example"
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["scan", "--plan", path]), 3)
        self.assertNotIn(path, err.getvalue())

    def test_opentofu_does_not_state_completeness(self):
        data = {"format_version": "1.2", "errored": False, "resource_changes": []}
        for options, fields, completeness, status in (
            ({}, {}, "unconfirmed", "incomplete"),
            ({"opentofu": True}, {}, "assumed", "complete_within_scope"),
            ({"opentofu": True}, {"errored": True}, "assumed", "incomplete"),
            # What a plan says about itself is always believed.
            ({"opentofu": True}, {"complete": False}, "stated", "incomplete"),
            ({"opentofu": True}, {"complete": True}, "stated", "complete_within_scope"),
        ):
            with self.subTest(options=options, fields=fields):
                report = analyze(parse_plan(data | fields, **options))
                self.assertEqual((report["plan_completeness"], report["analysis_status"]),
                                 (completeness, status))

    def test_forget_then_create(self):
        data = {"format_version": "1.2", "complete": True, "resource_changes": [
            {"address": "t.a", "mode": "managed", "change": {"actions": actions}}
            for actions in (["forget", "create"],)]}
        report = analyze(parse_plan(data, include_dependencies=True), include_risk=True)
        self.assertEqual(report["analysis_status"], "complete_within_scope")
        self.assertEqual(report["operation_counts"], {"forget-then-create": 1})
        self.assertEqual(report["risk_assessment"]["changes"][0]["rule_id"], "AO-RISK-004")

    def test_cli_incomplete_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.json"
            data = fixture()
            data["complete"] = False
            path.write_text(json.dumps(data), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["scan", "--plan", str(path), "--fail-on-destructive"]), 3)
            self.assertEqual(json.loads(out.getvalue())["decision"], "indeterminate")
