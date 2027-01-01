import contextlib
import copy
import io
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from andesops.analysis import analyze
from andesops.cli import main
from andesops.terraform.plan import parse_plan

FIXTURE = Path(__file__).parent / "fixtures" / "dependencies.plan.json"


def fixture():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def resources(data):
    return data["configuration"]["root_module"]["resources"]


def graph(data, **kwargs):
    return analyze(parse_plan(data, include_dependencies=True), **kwargs)["dependency_graph"]


def pairs(report):
    return {(edge["dependent_index"], edge["dependency_index"]) for edge in report["edges"]}


class DependencyTests(unittest.TestCase):
    def test_exact_root_edges_including_nested_block(self):
        result = graph(fixture())
        self.assertEqual(result["status"], "partial")
        self.assertEqual(pairs(result), {(2, 1), (3, 1), (3, 2), (4, 1), (4, 3)})
        self.assertEqual(len(result["nodes"]), 4)
        self.assertEqual(result["unmapped_resource_count"], 0)

    def test_default_does_not_compute_or_emit_graph(self):
        plan = parse_plan(fixture())
        self.assertIsNone(plan.dependency_graph)
        self.assertNotIn("dependency_graph", analyze(plan))

    def test_no_configuration_is_not_available(self):
        data = fixture()
        data.pop("configuration")
        result = graph(data)
        self.assertEqual(result["status"], "not_available")
        self.assertEqual(result["edges"], [])
        self.assertEqual(result["unmapped_resource_count"], 4)

    def test_invalid_root_resources_is_not_available(self):
        data = fixture()
        data["configuration"]["root_module"]["resources"] = {}
        self.assertEqual(graph(data)["status"], "not_available")

    def test_explicit_and_expression_evidence_deduplicate(self):
        data = fixture()
        resources(data)[1]["depends_on"] = ["azurerm_resource_group.lab"] * 2
        edges = graph(data)["edges"]
        edge = next(e for e in edges if (e["dependent_index"], e["dependency_index"]) == (2, 1))
        self.assertEqual(edge["evidence"], ["configuration_reference", "explicit_depends_on"])
        self.assertEqual(len(edges), 5)

    def test_no_prefix_guessing_or_local_or_module_resolution(self):
        data = fixture()
        resources(data)[1]["expressions"] = {
            "unsupported": {"references": [
                "azurerm_resource_group.lab.name", "azurerm_resource_group.laboratory",
                "var.example", "local.example", "module.child.output"
            ]}
        }
        result = graph(data)
        self.assertNotIn((2, 1), pairs(result))
        self.assertEqual(result["unresolved_reference_groups"], 1)

    def test_constant_containing_fake_reference_is_not_evidence(self):
        data = fixture()
        resources(data)[0]["expressions"]["example"] = {
            "constant_value": {"references": ["azurerm_subnet.lab"]}
        }
        self.assertNotIn((1, 3), pairs(graph(data)))

    def test_for_each_target_is_mapped_and_key_redacted(self):
        data = fixture()
        data["resource_changes"][0]["address"] += '["private-key"]'
        resources(data)[0]["for_each_expression"] = {"references": ["var.items"]}
        result = graph(data)
        self.assertEqual(result["unmapped_resource_count"], 0)
        self.assertIn((2, 1), pairs(result))
        self.assertNotIn("private-key", json.dumps(result))

    def test_indexed_source_is_mapped_without_expansion_expression(self):
        # Terraform 1.10 omits for_each_expression for calls such as toset(["a"]).
        data = fixture()
        data["resource_changes"][3]["address"] += '["a"]'
        result = graph(data)
        self.assertEqual(result["unmapped_resource_count"], 0)
        self.assertLessEqual({(4, 1), (4, 3)}, pairs(result))

    def test_references_next_to_constant_value_are_evidence(self):
        data = fixture()
        resources(data)[0]["expressions"] = {
            "flag": {"constant_value": True, "references": ["azurerm_subnet.lab"]}}
        result = graph(data)
        self.assertIn((1, 3), pairs(result))
        self.assertEqual(result["invalid_reference_groups"], 0)

    def test_dynamic_block_blind_spot_is_disclosed(self):
        self.assertIn("Dynamic blocks", " ".join(graph(fixture())["limitations"]))

    def test_module_resource_excluded_even_if_root_address_is_similar(self):
        data = fixture()
        data["resource_changes"][0]["address"] = "module.child.azurerm_resource_group.lab"
        result = graph(data)
        self.assertEqual(result["unmapped_resource_count"], 1)
        self.assertFalse(any(target == 1 for _, target in pairs(result)))

    def test_duplicate_change_address_is_ambiguous(self):
        data = fixture()
        data["resource_changes"].append(copy.deepcopy(data["resource_changes"][0]))
        result = graph(data)
        self.assertEqual(result["unmapped_resource_count"], 2)
        self.assertFalse(any(target in (1, 5) for _, target in pairs(result)))

    def test_duplicate_configuration_address_is_ambiguous(self):
        data = fixture()
        resources(data).append(copy.deepcopy(resources(data)[0]))
        result = graph(data)
        self.assertEqual(result["unmapped_resource_count"], 1)
        self.assertFalse(any(target == 1 for _, target in pairs(result)))

    def test_deposed_are_excluded_and_moved_are_kept(self):
        data = fixture()
        data["resource_changes"][0]["previous_address"] = "azurerm_resource_group.old"
        data["resource_changes"][1]["deposed"] = "example"
        result = graph(data)
        self.assertEqual(result["unmapped_resource_count"], 1)
        self.assertEqual(pairs(result), {(3, 1), (4, 1), (4, 3)})

    def test_mismatched_declaration_identity_excluded(self):
        data = fixture()
        resources(data)[0]["name"] = "wrong"
        result = graph(data)
        self.assertEqual(result["unmapped_resource_count"], 1)

    def test_malformed_references_do_not_create_edges(self):
        data = fixture()
        resources(data)[1]["expressions"] = {"bad": {"references": ["azurerm_resource_group.lab", 1]}}
        result = graph(data)
        self.assertEqual(result["invalid_reference_groups"], 1)
        self.assertNotIn((2, 1), pairs(result))

    def test_self_reference_excluded_and_cycle_does_not_recurse(self):
        data = fixture()
        resources(data)[0]["expressions"] = {
            "a": {"references": ["azurerm_resource_group.lab", "azurerm_subnet.lab"]}
        }
        result = graph(data)
        self.assertNotIn((1, 1), pairs(result))
        self.assertIn((1, 3), pairs(result))
        self.assertIn((3, 1), pairs(result))

    def test_graph_is_deterministic_and_redacted(self):
        data = fixture()
        result = graph(data)
        self.assertEqual(result, graph(data))
        output = json.dumps(result)
        self.assertNotIn("azurerm_", output)
        self.assertNotIn("SYNTHETIC_PRIVATE_NAME", output)
        self.assertIn("azurerm_subnet.lab", json.dumps(graph(data, include_addresses=True)))
        self.assertNotIn("SYNTHETIC_PRIVATE_NAME", json.dumps(graph(data, include_addresses=True)))

    def test_incomplete_plan_does_not_imply_graph_completion(self):
        data = fixture()
        data["complete"] = False
        report = analyze(parse_plan(data, include_dependencies=True))
        self.assertEqual(report["analysis_status"], "incomplete")
        self.assertTrue(report["dependency_graph"]["plan_incomplete"])

    def test_data_source_address(self):
        data = fixture()
        data["resource_changes"][0]["address"] = "data.azurerm_resource_group.lab"
        data["resource_changes"][0]["mode"] = "data"
        resources(data)[0]["address"] = "data.azurerm_resource_group.lab"
        resources(data)[0]["mode"] = "data"
        resources(data)[1]["expressions"] = {
            "group": {"references": ["data.azurerm_resource_group.lab.name",
                                    "data.azurerm_resource_group.lab"]}
        }
        self.assertIn((2, 1), pairs(graph(data)))

    def test_edge_budget_and_reference_budget(self):
        for field in ("MAX_GRAPH_EDGES", "MAX_REFERENCE_ENTRIES"):
            with self.subTest(field=field), patch(f"andesops.terraform.dependencies.{field}", 1):
                result = graph(fixture())
                self.assertTrue(result["budget_exhausted"])
                self.assertLessEqual(len(result["edges"]), 1)

    def test_cli_gate_unchanged(self):
        for flag, expected in (([], 0), (["--fail-on-destructive"], 2)):
            with self.subTest(flag=flag), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["scan", "--plan", str(FIXTURE), "--dependencies", *flag]),
                                 expected)
                self.assertIn("dependency_graph", json.loads(out.getvalue()))
