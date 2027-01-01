import json
import unittest
from pathlib import Path
from unittest.mock import patch

from andesops.analysis import analyze
from andesops.terraform.plan import load_plan, parse_plan

AZURE = Path(__file__).parent / "fixtures" / "azurerm"


def plan(changes, declared=None, state=None):
    """changes: name -> action; declared: name -> references; state: name -> recorded names."""
    raw = {
        "format_version": "1.2", "complete": True,
        "resource_changes": [
            {"address": f"t.{name}", "mode": "managed", "change": {"actions": [action]}}
            for name, action in changes.items()],
        "configuration": {"root_module": {"resources": [
            {"address": f"t.{name}", "mode": "managed", "type": "t", "name": name,
             "expressions": {"x": {"references": references}}}
            for name, references in (declared or {}).items()]}},
    }
    if state is not None:
        raw["prior_state"] = {"values": {"root_module": {"resources": [
            {"address": f"t.{name}", "values": {"password": "HIDDEN"},
             "depends_on": [f"t.{item}" for item in found]} for name, found in state.items()]}}}
    return raw


def graph(raw):
    report = analyze(parse_plan(raw, include_dependencies=True), include_addresses=True)
    return report["dependency_graph"]


def edges(raw):
    found = graph(raw)
    names = {node["resource_index"]: node["address"][2:] for node in found["nodes"]}
    return {(names[e["dependent_index"]], names[e["dependency_index"]], *e["evidence"])
            for e in found["edges"]}


class StateEvidenceTests(unittest.TestCase):
    def test_removed_resource_keeps_its_recorded_dependents(self):
        raw = plan({"old": "delete", "user": "no-op"}, {"user": []}, {"old": [], "user": ["old"]})
        self.assertEqual(edges(raw), {("user", "old", "prior_state")})
        self.assertEqual(graph(raw)["unmapped_resource_count"], 0)

    def test_reference_through_a_local_uses_the_record(self):
        raw = plan({"net": "update", "app": "no-op"}, {"net": [], "app": ["local.net"]},
                   {"net": [], "app": ["net"]})
        self.assertEqual(edges(raw), {("app", "net", "prior_state")})
        self.assertEqual(graph(raw)["unresolved_dependent_count"], 0)

    def test_new_resource_with_a_local_stays_unresolved(self):
        raw = plan({"net": "update", "app": "create"}, {"net": [], "app": ["local.net"]},
                   {"net": []})
        self.assertEqual(edges(raw), set())
        self.assertEqual(graph(raw)["unresolved_dependent_count"], 1)

    def test_complete_configuration_is_not_overridden_by_an_old_record(self):
        raw = plan({"net": "update", "app": "update"}, {"net": [], "app": []},
                   {"net": [], "app": ["net"]})
        self.assertEqual(edges(raw), set())

    def test_recorded_ancestors_are_not_reported_as_direct(self):
        state = {"a": [], "b": ["a"], "c": ["a", "b"], "d": ["a", "b", "c"]}
        raw = plan(dict.fromkeys(state, "delete"), {}, state)
        self.assertEqual({edge[:2] for edge in edges(raw)}, {("b", "a"), ("c", "b"), ("d", "c")})

    def test_mixed_evidence_keeps_every_dependent_reachable(self):
        # b dropped its reference to old; a depended on old only through b.
        raw = plan({"old": "delete", "b": "update", "a": "no-op"}, {"b": [], "a": ["t.b"]},
                   {"old": [], "b": ["old"], "a": ["b", "old"]})
        self.assertEqual({edge[:2] for edge in edges(raw)}, {("a", "b"), ("b", "old")})

    def test_module_instances_are_not_mixed(self):
        def address(key, name):
            return f'module.m["{key}"].t.{name}'
        raw = plan({})
        raw["resource_changes"] = [
            {"address": address(key, name), "mode": "managed", "change": {"actions": ["delete"]}}
            for key in "xy" for name in ("net", "vm")]
        raw["prior_state"] = {"values": {"root_module": {"child_modules": [
            {"resources": [{"address": address(key, "net")},
                           {"address": address(key, "vm"), "depends_on": ["module.m.t.net"]}]}
            for key in "xy"]}}}
        found = graph(raw)
        self.assertEqual({(e["dependent_index"], e["dependency_index"]) for e in found["edges"]},
                         {(2, 1), (4, 3)})

    def test_malformed_or_ambiguous_state_is_not_evidence(self):
        for state in (None, [], {"values": {"root_module": {"resources": {}}}},
                      {"values": {"root_module": {"resources": [
                          {"address": "t.old"}, {"address": "t.old"}]}}},
                      {"values": {"root_module": {"resources": [
                          {"address": "t.old", "depends_on": [1]}]}}},
                      {"values": {"root_module": {"resources": [
                          {"address": "t.old", "deposed_key": "k"}]}}}):
            raw = plan({"old": "delete"})
            raw["prior_state"] = state
            with self.subTest(state=state):
                self.assertEqual(graph(raw)["unmapped_resource_count"], 1)

    def test_cyclic_records_terminate_and_budgets_are_reported(self):
        state = {"a": ["b"], "b": ["a"]}
        raw = plan(dict.fromkeys(state, "delete"), {}, state)
        self.assertEqual({edge[:2] for edge in edges(raw)}, {("a", "b"), ("b", "a")})
        with patch("andesops.terraform.dependencies.MAX_GRAPH_EDGES", 1):
            self.assertTrue(graph(raw)["budget_exhausted"])

    def test_state_values_are_never_reported(self):
        raw = plan({"old": "delete", "user": "no-op"}, {"user": []}, {"old": [], "user": ["old"]})
        report = analyze(parse_plan(raw, include_dependencies=True), include_addresses=True,
                         include_impact=True, include_risk=True)
        self.assertNotIn("HIDDEN", json.dumps(report))

    def test_data_source_already_read_is_followed(self):
        raw = plan({"net": "update", "app": "no-op"}, {"net": [], "app": ["data.t.info.id",
                                                                        "data.t.info"]})
        raw["configuration"]["root_module"]["resources"].append(
            {"address": "data.t.info", "mode": "data", "type": "t", "name": "info",
             "expressions": {"id": {"references": ["t.net.id", "t.net"]}}})
        self.assertEqual(edges(raw), {("app", "net", "data_source_reference")})


class AzurePlanTests(unittest.TestCase):
    """Plans generated by Terraform 1.10.5 and azurerm 5.16.0, reduced to structure."""

    def attention(self, name):
        report = analyze(load_plan(AZURE / f"{name}.plan.json", include_dependencies=True),
                         include_risk=True, include_addresses=True)
        self.assertEqual(report["dependency_graph"]["unmapped_resource_count"], 0)
        return {item["address"].removeprefix("azurerm_"):
                (item["attention"], item["total_dependents"])
                for item in report["risk_assessment"]["changes"]}

    def test_rename_counts_everything_attached_to_the_network(self):
        found = self.attention("rename")
        self.assertEqual(found["virtual_network.lab"], ("high", 3))
        self.assertEqual(found['subnet.lab["app"]'], ("high", 1))
        self.assertEqual(found['subnet.lab["data"]'], ("medium", 0))

    def test_removed_group_has_no_remaining_dependents(self):
        self.assertEqual(self.attention("remove-nsg")["network_security_group.app"], ("medium", 0))

    def test_tag_change_is_low(self):
        self.assertEqual(self.attention("tag"), {"virtual_network.lab": ("low", 3)})


class MovedTests(unittest.TestCase):
    """A real Terraform 1.10.5 plan: renames, a renamed module and a new instance key."""

    def test_dependents_that_record_the_old_address(self):
        raw = json.loads((AZURE.parent / "moved.plan.json").read_text(encoding="utf-8"))
        found = graph(raw)
        self.assertEqual(found["unmapped_resource_count"], 0)
        names = {node["resource_index"]: node["address"].replace("terraform_data.", "")
                 for node in found["nodes"]}
        self.assertEqual(
            {(names[e["dependent_index"]], names[e["dependency_index"]]) for e in found["edges"]},
            {("sub", "network"), ("loc", "network"),
             ("module.new.b", "module.new.a"), ("user", "module.new.a")})

    def test_reused_old_address_keeps_both(self):
        # b was a, and a new resource called a appeared; user recorded the old a.
        raw = plan({"a": "create", "b": "update", "user": "update"},
                   {"a": [], "b": [], "user": ["local.x"]},
                   {"b": [], "user": ["a"]})
        raw["resource_changes"][1]["previous_address"] = "t.a"
        self.assertEqual({edge[:2] for edge in edges(raw)}, {("user", "a"), ("user", "b")})


if __name__ == "__main__":
    unittest.main()
