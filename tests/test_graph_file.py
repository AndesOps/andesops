"""The output of terraform graph, which has what the JSON plan leaves out."""

import contextlib
import io
import json
import tempfile
import time
import unittest
from pathlib import Path

from andesops.cli import main
from andesops.terraform.graph_file import GraphError, parse_graph

FIXTURES = Path(__file__).parent / "fixtures" / "terraform-graph"
PLAN = FIXTURES / "new.plan.json"
SIMPLE, FULL = FIXTURES / "simple.dot", FIXTURES / "full.dot"


def run(*args):
    out, error = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(error):
        code = main(["scan", *(str(item) for item in args)])
    return code, out.getvalue() or error.getvalue()


def dot(*lines):
    return "\n".join(["digraph G {", *(f"  {line};" for line in lines), "}"])


class ParserTests(unittest.TestCase):
    def test_both_formats_say_the_same(self):
        simple = parse_graph(SIMPLE.read_text(encoding="utf-8"))
        self.assertEqual(simple, parse_graph(FULL.read_text(encoding="utf-8")))
        self.assertEqual(simple.needs, {
            "module.app.terraform_data.api": ("terraform_data.database",),
            "terraform_data.after": ("terraform_data.by_local",),
            "terraform_data.by_local": ("terraform_data.database",),
            "terraform_data.by_several": ("terraform_data.network",),
            "terraform_data.by_trigger": ("terraform_data.database",),
            "terraform_data.database": (),
            "terraform_data.direct": ("terraform_data.network",),
            "terraform_data.network": ()})

    def test_steps_between_resources(self):
        """A provider can need a resource too, and deleting goes in the opposite order."""
        found = parse_graph(dot(
            '"[root] a.x (expand)" -> "[root] provider[\\"r/azurerm\\"]"',
            '"[root] provider[\\"r/azurerm\\"]" -> "[root] var.v"',
            '"[root] var.v" -> "[root] module.m.output.o (expand)"',
            '"[root] module.m.output.o (expand)" -> "[root] module.m.data.b.y (expand)"',
            '"[root] c.z (expand)" -> "[root] a.x (destroy)"',
            '"[root] a.x (destroy)" -> "[root] c.z (destroy)"'))
        self.assertEqual(found.needs, {
            "a.x": ("module.m.data.b.y",), "module.m.data.b.y": ()})

    def test_what_is_reached_through_another_resource(self):
        found = parse_graph(dot('"a.a" -> "a.b"', '"a.b" -> "a.c"', '"a.a" -> "a.c"'))
        self.assertEqual(found.needs["a.a"], ("a.b",))

    def test_invalid_graphs(self):
        for text in ("", "{}", "graph {}", dot('"a.a" -> "a.b"', '"a.b" -> "a.a"'),
                     dot('"secret.a" -> secret')):
            with self.subTest(text=text), self.assertRaises(GraphError) as caught:
                parse_graph(text)
            self.assertNotIn("secret", str(caught.exception))

    def test_a_large_graph(self):
        lines = [f'"[root] r.n{number} (expand)" -> "[root] local.l{number}"'
                 for number in range(5000)]
        lines += [f'"[root] local.l{number}" -> "[root] r.n{number + step} (expand)"'
                  for number in range(5000) for step in (1, 2, 3)]
        start = time.monotonic()
        found = parse_graph(dot(*lines))
        self.assertLess(time.monotonic() - start, 20)
        self.assertEqual(found.needs["r.n10"], ("r.n11",))


class ScanTests(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def report(self, *args, plan=PLAN):
        code, output = run("--plan", plan, "--dependencies", "--include-addresses", *args)
        self.assertEqual(code, 0, output)
        return json.loads(output)["dependency_graph"]

    def edges(self, graph):
        names = {node["resource_index"]: node["address"].replace("terraform_data.", "")
                 for node in graph["nodes"]}
        return {(names[edge["dependent_index"]], names[edge["dependency_index"]]):
                edge["evidence"] for edge in graph["edges"]}

    def write(self, name, content):
        path = self.folder / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_the_dependencies_that_the_plan_leaves_out(self):
        before, after = self.report(), self.report("--graph", SIMPLE)
        known = {("direct", "network[1]"): ["configuration_reference"],
                 ("after", "by_local"): ["configuration_reference"]}
        self.assertEqual(self.edges(before), known)
        self.assertEqual(before["unresolved_dependent_count"], 5)
        self.assertFalse(before["terraform_graph_used"])
        graph = ["terraform_graph"]
        self.assertEqual(self.edges(after), known | {
            ("by_local", "database"): graph, ("by_trigger", "database"): graph,
            ('by_several["a.1"]', "network[0]"): graph,
            ('by_several["a.1"]', "network[1]"): graph,
            ('by_several["b"]', "network[0]"): graph, ('by_several["b"]', "network[1]"): graph,
            ('module.app["east"].api', "database"): graph,
            ('module.app["west"].api', "database"): graph})
        self.assertEqual(after["unresolved_dependent_count"], 0)
        self.assertTrue(after["terraform_graph_used"])
        self.assertEqual(after, self.report("--graph", FULL))

    def test_files_saved_on_windows(self):
        text = SIMPLE.read_text(encoding="utf-8")
        for encoding in ("utf-16", "utf-8-sig"):
            path = self.folder / encoding
            path.write_bytes(text.replace("\n", "\r\n").encode(encoding))
            self.assertEqual(self.report("--graph", path), self.report("--graph", SIMPLE))

    def test_the_review_counts_them(self):
        """A change in the database affects resources that only the graph connects."""
        raw = json.loads(PLAN.read_text(encoding="utf-8"))
        for entry in raw["resource_changes"]:
            if entry["address"] == "terraform_data.database":
                entry["change"]["actions"] = ["delete", "create"]
        plan = self.write("plan.json", json.dumps(raw))
        counts = []
        for args in ((), ("--graph", SIMPLE)):
            report = json.loads(run("--plan", plan, "--risk", "--include-addresses", *args)[1])
            counts.append(next(item["total_dependents"] for item in
                               report["risk_assessment"]["changes"]
                               if item["address"] == "terraform_data.database"))
        self.assertEqual(counts, [0, 5])

    def test_the_note_says_how_to_follow_them(self):
        self.assertIn("Use --graph to follow them.", run("--plan", PLAN, "--format=text")[1])
        self.assertNotIn("could not be followed",
                         run("--plan", PLAN, "--format=text", "--graph", SIMPLE)[1])

    def test_an_instance_that_the_graph_cannot_tell(self):
        """One instance is known and another could be used through a local."""
        raw = json.loads(PLAN.read_text(encoding="utf-8"))
        for entry in raw["configuration"]["root_module"]["resources"]:
            if entry["address"] == "terraform_data.direct":
                entry["depends_on"] = ["local.networks"]
        graph = self.report("--graph", SIMPLE, plan=self.write("plan.json", json.dumps(raw)))
        self.assertNotIn(("direct", "network[0]"), self.edges(graph))
        self.assertEqual(graph["unresolved_dependent_count"], 1)

    def test_a_resource_that_the_configuration_no_longer_has(self):
        """The graph cannot have it, and the prior state still does."""
        raw = json.loads(PLAN.read_text(encoding="utf-8"))
        raw["resource_changes"].append({"address": "terraform_data.old", "mode": "managed",
                                        "change": {"actions": ["delete"]}})
        raw["prior_state"] = {"values": {"root_module": {"resources": [
            {"address": "terraform_data.old", "depends_on": []},
            {"address": "terraform_data.by_local", "depends_on": ["terraform_data.old"]}]}}}
        graph = self.report("--graph", SIMPLE, plan=self.write("plan.json", json.dumps(raw)))
        self.assertEqual(self.edges(graph)["by_local", "old"], ["prior_state"])

    def test_instances_of_a_module_stay_apart(self):
        """What is inside one instance does not use what is inside another."""
        raw = json.loads(PLAN.read_text(encoding="utf-8"))
        inside = raw["configuration"]["root_module"]["module_calls"]["app"]["module"]
        inside["resources"].append({"address": "terraform_data.key", "mode": "managed",
                                    "type": "terraform_data", "name": "key"})
        for key in ("east", "west"):
            raw["resource_changes"].append({
                "address": f'module.app["{key}"].terraform_data.key', "mode": "managed",
                "change": {"actions": ["create"]}})
        text = SIMPLE.read_text(encoding="utf-8").replace("digraph G {", (
            'digraph G {\n"module.app.terraform_data.api" -> "module.app.terraform_data.key";'))
        graph = self.report("--graph", self.write("g.dot", text),
                            plan=self.write("plan.json", json.dumps(raw)))
        self.assertEqual({pair for pair in self.edges(graph) if pair[1].endswith("key")}, {
            (f'module.app["{key}"].api', f'module.app["{key}"].key') for key in ("east", "west")})

    def test_a_data_source_that_is_not_in_the_plan(self):
        text = SIMPLE.read_text(encoding="utf-8").replace(
            '"terraform_data.by_local" -> "terraform_data.database"',
            '"terraform_data.by_local" -> "data.x.read";\n"data.x.read" -> "data.x.other";\n'
            '"data.x.other" -> "terraform_data.database"')
        graph = self.report("--graph", self.write("g.dot", text))
        self.assertIn(("by_local", "database"), self.edges(graph))

    def test_the_graph_of_another_project(self):
        lines = SIMPLE.read_text(encoding="utf-8").splitlines()
        other = self.write("g.dot", "\n".join(line for line in lines if "by_trigger" not in line))
        code, output = run("--plan", PLAN, "--graph", other)
        self.assertEqual(code, 3)
        self.assertIn("does not have every resource of the plan", output)
        self.assertNotIn("by_trigger", output)

    def test_unreadable_files(self):
        broken = self.folder / "broken.dot"
        broken.write_bytes(b"digraph \xff")
        for path in (self.folder / "missing.dot", broken):
            self.assertEqual(run("--plan", PLAN, "--graph", path),
                             (3, "AndesOps: Unable to read the graph.\n"))

    def test_names_are_hidden_unless_requested(self):
        self.assertNotIn("by_trigger", run("--plan", PLAN, "--impact", "--graph", SIMPLE)[1])


if __name__ == "__main__":
    unittest.main()
