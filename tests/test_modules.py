"""Hand-authored plans exercising count, for_each and module resolution."""

import json
import unittest
from unittest.mock import patch

from andesops.analysis import analyze
from andesops.terraform.plan import parse_plan

T = "terraform_data."


def refs(*items):
    return {"references": list(items)}


def res(name, *references, mode="managed", **extra):
    prefix = "data." if mode == "data" else ""
    return {"address": f"{prefix}{T}{name}", "mode": mode, "type": "terraform_data",
            "name": name, "expressions": {"input": refs(*references)} if references else {},
            **extra}


def scan(root, addresses, **options):
    changes = [{"address": a,
                "mode": "data" if a.startswith("data.") or ".data." in a else "managed",
                "change": {"actions": ["update"]}} for a in addresses]
    plan = parse_plan({"format_version": "1.2", "complete": True, "resource_changes": changes,
                       "configuration": {"root_module": root}}, include_dependencies=True)
    return analyze(plan, include_addresses=True, **options)


def edges(root, addresses):
    graph = scan(root, addresses)["dependency_graph"]
    names = {n["resource_index"]: n["address"] for n in graph["nodes"]}
    return {(names[e["dependent_index"]], names[e["dependency_index"]]): e["evidence"]
            for e in graph["edges"]}


COUNT = {"count_expression": {"constant_value": 2}}


class InstanceTests(unittest.TestCase):
    ADDRESSES = [T + "a[0]", T + "a[1]", T + "b"]

    def test_specific_index_does_not_reach_siblings(self):
        root = {"resources": [res("a", **COUNT),
                              res("b", T + "a[0].output", T + "a[0]", T + "a")]}
        self.assertEqual(set(edges(root, self.ADDRESSES)), {(T + "b", T + "a[0]")})

    def test_whole_resource_reference_after_specific_one_is_kept(self):
        root = {"resources": [res("a", **COUNT), res("b", T + "a[0]", T + "a", T + "a")]}
        self.assertEqual(len(edges(root, self.ADDRESSES)), 2)

    def test_expansion_expression_is_evidence(self):
        root = {"resources": [res("b"), res("a", count_expression=refs(T + "b.output", T + "b"))]}
        self.assertEqual(set(edges(root, self.ADDRESSES)),
                         {(T + "a[0]", T + "b"), (T + "a[1]", T + "b")})

    def test_quoted_key_with_separators(self):
        key = T + 'a["x.y[0]\\"z"]'
        root = {"resources": [res("a", for_each_expression=refs("var.items")),
                              res("b", key + ".output", key, T + "a")]}
        self.assertEqual(set(edges(root, [key, T + "b"])), {(T + "b", key)})


class ModuleTests(unittest.TestCase):
    def test_input_and_output_connect_resources(self):
        child = {"resources": [res("inner", "var.value")],
                 "outputs": {"id": {"expression": refs(T + "inner.id", T + "inner")}}}
        root = {"resources": [res("source"), res("sink", "module.m.id", "module.m")],
                "module_calls": {"m": {"module": child,
                                       "expressions": {"value": refs(T + "source")}}}}
        inner = "module.m." + T + "inner"
        self.assertEqual(edges(root, [T + "source", inner, T + "sink"]), {
            (inner, T + "source"): ["module_reference"],
            (T + "sink", inner): ["module_reference"]})
        report = scan(root, [T + "source", inner, T + "sink"], include_impact=True)
        seed = report["impact_analysis"]["seeds"][0]
        self.assertEqual([(i["address"], i["distance"]) for i in seed["potentially_affected"]],
                         [(inner, 1), (T + "sink", 2)])

    def test_module_instances_stay_separate(self):
        child = {"resources": [res("x"), res("y", T + "x")],
                 "outputs": {"id": {"expression": refs(T + "x")}}}
        root = {"resources": [res("sink", 'module.m["a"].id', 'module.m["a"]', "module.m")],
                "module_calls": {"m": {"module": child, "for_each_expression": refs("var.i")}}}
        a, b = 'module.m["a"].' + T, 'module.m["b"].' + T
        self.assertEqual(set(edges(root, [a + "x", a + "y", b + "x", b + "y", T + "sink"])),
                         {(a + "y", a + "x"), (b + "y", b + "x"), (T + "sink", a + "x")})

    def test_module_instances_without_expansion_expression(self):
        child = {"resources": [res("x", "var.v")]}
        root = {"resources": [res("s")], "module_calls": {
            "m": {"module": child, "expressions": {"v": refs(T + "s")}}}}
        instance = 'module.m["a"].' + T + "x"
        self.assertEqual(set(edges(root, [T + "s", instance])), {(instance, T + "s")})

    def test_nested_and_resourceless_modules_forward_references(self):
        leaf = {"resources": [res("deep", "var.v")]}
        middle = {"module_calls": {"leaf": {"module": leaf,
                                             "expressions": {"v": refs("var.v")}}}}
        forward = {"outputs": {"out": {"expression": refs("var.v")}}}
        root = {"resources": [res("source")], "module_calls": {
            "forward": {"module": forward, "expressions": {"v": refs(T + "source")}},
            "middle": {"module": middle,
                       "expressions": {"v": refs("module.forward.out", "module.forward")}}}}
        deep = "module.middle.module.leaf." + T + "deep"
        self.assertEqual(set(edges(root, [T + "source", deep])), {(deep, T + "source")})

    def test_module_depends_on_in_both_directions(self):
        root = {"resources": [res("first"), res("last", depends_on=["module.m"])],
                "module_calls": {"m": {"module": {"resources": [res("inner")]},
                                       "depends_on": [T + "first"]}}}
        inner = "module.m." + T + "inner"
        self.assertEqual(edges(root, [T + "first", inner, T + "last"]), {
            (inner, T + "first"): ["explicit_depends_on"],
            (T + "last", inner): ["explicit_depends_on"]})

    def test_same_name_in_other_module_is_not_confused(self):
        root = {"resources": [res("x")], "module_calls": {
            "m": {"module": {"resources": [res("x"), res("y", T + "x")]}}}}
        m = "module.m." + T
        self.assertEqual(set(edges(root, [T + "x", m + "x", m + "y"])), {(m + "y", m + "x")})

    def test_data_source_in_module(self):
        child = {"resources": [res("d", mode="data"), res("y", "data." + T + "d")]}
        data, y = "module.m.data." + T + "d", "module.m." + T + "y"
        root = {"module_calls": {"m": {"module": child}}}
        self.assertEqual(set(edges(root, [data, y])), {(y, data)})

    def test_cyclic_outputs_terminate(self):
        child = {"outputs": {"o": {"expression": refs("var.v")}}}
        root = {"resources": [res("x", "module.m.o")], "module_calls": {
            "m": {"module": child, "expressions": {"v": refs("module.m.o")}}}}
        self.assertEqual(edges(root, [T + "x"]), {})

    def test_locals_are_reported_as_a_blind_spot(self):
        graph = scan({"resources": [res("x", "local.a.b", "local.a", "local.c")]},
                     [T + "x"])["dependency_graph"]
        self.assertEqual(graph["unresolved_local_references"], 2)

    def test_malformed_modules_do_not_crash(self):
        inner = "module.m." + T + "x"
        for calls in ([], {"m": 1}, {"m": {"module": []}}, {"m": {"module": {"resources": 1}}}):
            with self.subTest(calls=calls):
                graph = scan({"module_calls": calls}, [inner])["dependency_graph"]
                self.assertEqual(graph["unmapped_resource_count"], 1)

    def test_resolution_budget(self):
        root = {"resources": [res("a", **COUNT), res("b", T + "a")]}
        with patch("andesops.terraform.dependencies.MAX_RESOLUTION_STEPS", 1):
            graph = scan(root, InstanceTests.ADDRESSES)["dependency_graph"]
        self.assertTrue(graph["budget_exhausted"])
        self.assertEqual(json.dumps(graph["edges"]), "[]")


if __name__ == "__main__":
    unittest.main()
