import contextlib
import io
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from andesops.analysis import analyze
from andesops.cli import main
from andesops.review.impact import build_impact
from andesops.terraform.dependencies import Dependency, DependencyGraph
from andesops.terraform.plan import Change, Plan, parse_plan

FIXTURE = Path(__file__).parent / "fixtures" / "dependencies.plan.json"


def fixture():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def report(data, *, addresses=False):
    return analyze(parse_plan(data, include_dependencies=True),
                   include_impact=True, include_addresses=addresses)["impact_analysis"]


def seed(result, index):
    return next(item for item in result["seeds"] if item["resource_index"] == index)


def targets(item):
    return [(t["resource_index"], t["distance"]) for t in item["potentially_affected"]]


def synthetic_graph(operations, pairs):
    changes = tuple(
        Change(i, f"terraform_data.node{i}", operation, False, False, "managed")
        for i, operation in enumerate(operations, 1)
    )
    # Input pairs are (dependency, dependent), i.e. the propagation direction.
    edges = tuple(Dependency(dependent, dependency, ("configuration_reference",))
                  for dependency, dependent in pairs)
    return Plan(changes, True, False, False,
                DependencyGraph(True, tuple(range(1, len(changes) + 1)), edges))


class ImpactTests(unittest.TestCase):
    def test_fixture_direct_and_transitive(self):
        result = report(fixture())
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["seed_count"], 2)
        self.assertEqual(targets(seed(result, 2)), [(3, 1), (4, 2)])
        self.assertEqual(targets(seed(result, 3)), [(4, 1)])
        self.assertEqual(result["affected_pair_count"], 3)
        self.assertEqual(result["unique_potentially_affected_resource_count"], 2)

    def test_evidence_path_is_contiguous_and_oriented(self):
        result = report(fixture())
        path = seed(result, 2)["potentially_affected"][1]["evidence_path"]
        self.assertEqual([(e["dependency_index"], e["dependent_index"]) for e in path],
                         [(2, 3), (3, 4)])
        self.assertEqual(path[0]["evidence"], ["configuration_reference"])

    def test_upstream_dependencies_are_not_reported(self):
        result = report(fixture())
        self.assertNotIn(1, [t[0] for t in targets(seed(result, 2))])

    def test_diamond_shortest_path_and_stable_order(self):
        plan = synthetic_graph(["update", "no-op", "no-op", "no-op"],
                               [(1, 3), (3, 4), (1, 2), (2, 4)])
        result = build_impact(plan)
        self.assertEqual([(t.resource_index, t.distance) for t in result.seeds[0].affected],
                         [(2, 1), (3, 1), (4, 2)])
        path = result.seeds[0].affected[-1].path
        self.assertEqual([(e.dependency_index, e.dependent_index) for e in path],
                         [(1, 2), (2, 4)])
        self.assertEqual(result, build_impact(plan))

    def test_direct_path_preferred_over_longer_path(self):
        plan = synthetic_graph(["update", "no-op", "no-op"], [(1, 2), (2, 3), (1, 3)])
        result = build_impact(plan)
        self.assertEqual(result.seeds[0].affected[-1].distance, 1)

    def test_cycle_does_not_include_seed_or_duplicate_targets(self):
        plan = synthetic_graph(["update", "no-op", "no-op"], [(1, 2), (2, 3), (3, 1)])
        result = build_impact(plan)
        self.assertTrue(result.cycle_observed)
        self.assertEqual([t.resource_index for t in result.seeds[0].affected], [2, 3])

    def test_disconnected_cycle_is_reported_without_false_impact(self):
        plan = synthetic_graph(["update", "no-op", "no-op"], [(2, 3), (3, 2)])
        result = build_impact(plan)
        self.assertTrue(result.cycle_observed)
        self.assertEqual(result.seeds[0].affected, ())

    def test_acyclic_graph(self):
        self.assertFalse(report(fixture())["cycle_observed"])

    def test_missing_configuration_is_unavailable_not_safe(self):
        data = fixture()
        data.pop("configuration")
        result = report(data)
        self.assertEqual(result["status"], "not_available")
        self.assertIsNone(result["cycle_observed"])
        self.assertEqual(result["unmapped_seed_count"], 2)
        self.assertTrue(all(s["status"] == "not_mapped" for s in result["seeds"]))

    def test_unmapped_deleted_resource_preserves_seed(self):
        data = fixture()
        data["resource_changes"][2]["change"]["actions"] = ["delete"]
        data["configuration"]["root_module"]["resources"].pop(2)
        result = report(data)
        self.assertEqual(seed(result, 3)["status"], "not_mapped")
        self.assertEqual(result["unmapped_seed_count"], 1)
        self.assertEqual(targets(seed(result, 3)), [])

    def test_only_managed_mutating_operations_seed(self):
        for action in ("no-op", "read"):
            data = fixture()
            data["resource_changes"][1]["change"]["actions"] = [action]
            self.assertEqual(report(data)["seed_count"], 1)
        data = fixture()
        data["resource_changes"][1]["mode"] = "data"
        self.assertEqual(report(data)["seed_count"], 1)

    def test_forget_does_not_change_operation_to_delete(self):
        data = fixture()
        data["resource_changes"][1]["change"]["actions"] = ["forget"]
        self.assertEqual(seed(report(data), 2)["operation"], "forget")

    def test_create_can_be_seed(self):
        data = fixture()
        data["resource_changes"][1]["change"]["actions"] = ["create"]
        self.assertEqual(seed(report(data), 2)["operation"], "create")

    def test_no_changes_is_partial_with_zero_seeds(self):
        data = fixture()
        for entry in data["resource_changes"]:
            entry["change"]["actions"] = ["no-op"]
        result = report(data)
        self.assertEqual(result["seed_count"], 0)
        self.assertEqual(result["status"], "partial")

    def test_incomplete_plan_is_explicit(self):
        data = fixture()
        data["complete"] = False
        self.assertTrue(report(data)["plan_incomplete"])

    def test_graph_budget_is_independently_reported(self):
        with patch("andesops.terraform.dependencies.MAX_GRAPH_EDGES", 1):
            result = report(fixture())
        self.assertTrue(result["graph_budget_exhausted"])
        self.assertFalse(result["budget_exhausted"])

    def test_depth_limit_preserves_known_path_and_marks_truncation(self):
        with patch("andesops.review.impact.MAX_IMPACT_HOPS", 1):
            result = report(fixture())
        self.assertTrue(result["depth_limited"])
        self.assertTrue(seed(result, 2)["depth_limited"])
        self.assertEqual(targets(seed(result, 2)), [(3, 1)])

    def test_global_pair_budget_and_omitted_seeds(self):
        with patch("andesops.review.impact.MAX_IMPACT_PAIRS", 1):
            result = report(fixture())
        self.assertTrue(result["budget_exhausted"])
        self.assertEqual(result["affected_pair_count"], 1)
        self.assertEqual(result["omitted_seed_count"], 1)
        self.assertTrue(seed(result, 2)["budget_limited"])

    def test_global_traversal_budget_including_visited_edges(self):
        plan = synthetic_graph(["update", "no-op"], [(1, 2), (2, 1)])
        with patch("andesops.review.impact.MAX_TRAVERSAL_STEPS", 1):
            result = build_impact(plan)
        self.assertEqual(result.traversal_steps, 1)
        self.assertTrue(result.budget_exhausted)
        self.assertEqual([t.resource_index for t in result.seeds[0].affected], [2])

    def test_seed_budget_is_explicit(self):
        with patch("andesops.review.impact.MAX_IMPACT_SEEDS", 1):
            result = report(fixture())
        self.assertEqual(result["seed_count"], 2)
        self.assertEqual(result["reported_seed_count"], 1)
        self.assertEqual(result["omitted_seed_count"], 1)
        self.assertTrue(result["budget_exhausted"])

    def test_privacy_and_optional_addresses(self):
        output = json.dumps(report(fixture()))
        self.assertNotIn("azurerm_", output)
        self.assertNotIn("SYNTHETIC_PRIVATE_NAME", output)
        opted_in = json.dumps(report(fixture(), addresses=True))
        self.assertIn("azurerm_subnet.lab", opted_in)
        self.assertNotIn("SYNTHETIC_PRIVATE_NAME", opted_in)

    def test_existing_scan_and_dependency_only_reports_unchanged(self):
        self.assertNotIn("impact_analysis", analyze(parse_plan(fixture())))
        self.assertNotIn("impact_analysis",
                         analyze(parse_plan(fixture(), include_dependencies=True)))

    def test_impact_without_parsed_graph_is_unavailable(self):
        result = analyze(parse_plan(fixture()), include_impact=True)["impact_analysis"]
        self.assertEqual(result["status"], "not_available")

    def test_cli_impact_implies_graph_and_keeps_gate(self):
        for flags, expected in (([], 0), (["--fail-on-destructive"], 2)):
            with self.subTest(flags=flags), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["scan", "--plan", str(FIXTURE), "--impact", *flags]),
                                 expected)
                result = json.loads(out.getvalue())
                self.assertIn("dependency_graph", result)
                self.assertIn("impact_analysis", result)

    def test_adjacency_nonrecursive_on_long_chain(self):
        plan = synthetic_graph(["update"] + ["no-op"] * 1200,
                               [(i, i + 1) for i in range(1, 1201)])
        result = build_impact(plan)
        self.assertFalse(result.cycle_observed)
        self.assertTrue(result.seeds[0].depth_limited)
        self.assertEqual(len(result.seeds[0].affected), 16)
