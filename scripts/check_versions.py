"""Require the same review for the plans of other versions of Terraform and OpenTofu.

Usage: check_versions.py terraform|tofu. It uses only resources that live in the state file, in
a temporary directory, and compares them with a plan made by Terraform 1.10.5.
"""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "terraform-modules"
GRAPH = ROOT / "tests" / "fixtures" / "terraform-graph"
KEPT_OBJECT = """
variable "gen" { default = 1 }
resource "terraform_data" "kept" {
  triggers_replace = var.gen
  lifecycle { destroy = false }
}
"""


def run(folder: Path, *command: str) -> str:
    result = subprocess.run(command, cwd=folder, text=True, capture_output=True, timeout=120)
    if result.returncode:
        raise SystemExit(f"{' '.join(command)} failed:\n{result.stderr[-3000:]}")
    return result.stdout


def plan(tool: str, folder: Path, *options: str) -> Path:
    """Apply the first generation, and plan the second one."""
    run(folder, tool, "init", "-input=false", "-no-color")
    run(folder, tool, "apply", "-input=false", "-no-color", "-auto-approve")
    run(folder, tool, "plan", "-input=false", "-no-color", "-var=gen=2", "-out=plan", *options)
    path = folder / "plan.json"
    path.write_text(run(folder, tool, "show", "-json", "plan"), encoding="utf-8")
    return path


def scan(path: Path, *options: str) -> tuple[int, dict]:
    command = [sys.executable, "-m", "andesops", "scan", "--plan", str(path), "--impact",
               "--risk", "--include-addresses", *options]
    result = subprocess.run(command, text=True, capture_output=True, timeout=120)
    return result.returncode, json.loads(result.stdout)


def check_graph(tool: str, folder: Path) -> int:
    """Each version writes its graph in its own way, and all must give the same dependencies."""
    shutil.copytree(GRAPH, folder)
    _, expected = scan(folder / "new.plan.json", "--graph", str(folder / "simple.dot"))
    run(folder, tool, "init", "-input=false", "-no-color")
    run(folder, tool, "plan", "-input=false", "-no-color", "-out=plan")
    path, graph = folder / "plan.json", folder / "graph.dot"
    path.write_text(run(folder, tool, "show", "-json", "plan"), encoding="utf-8")
    graph.write_text(run(folder, tool, "graph"), encoding="utf-8")
    code, found = scan(path, "--graph", str(graph), "--opentofu")
    # Only the dependencies: OpenTofu gives a reason for replace_triggered_by in new resources.
    if code or comparable(found)["dependency_graph"] != comparable(expected)["dependency_graph"]:
        print(json.dumps(found, indent=2))
        raise SystemExit(f"The graph gives other dependencies (exit code {code}).")
    return sum("terraform_graph" in edge["evidence"]
               for edge in found["dependency_graph"]["edges"])


def by_address(value: object, names: dict[int, str]) -> object:
    """Replace positions with names, because each tool can order the resources in its way."""
    if isinstance(value, dict):
        return {key: names.get(item, item) if key.endswith("_index")
                else by_address(item, names) for key, item in value.items()}
    if isinstance(value, list):
        return sorted((by_address(item, names) for item in value),
                      key=lambda item: json.dumps(item, sort_keys=True))
    return value


def comparable(report: dict) -> dict:
    names = {node["resource_index"]: node["address"]
             for node in report["dependency_graph"]["nodes"]}
    ignored = ("plan_completeness", "limitations")
    return by_address({key: value for key, value in report.items() if key not in ignored}, names)


def main() -> None:
    tool = sys.argv[1]
    with tempfile.TemporaryDirectory() as temporary:
        modules = Path(temporary) / "modules"
        shutil.copytree(FIXTURE, modules)
        (modules / "change.plan.json").unlink()
        path = plan(tool, modules)
        stated = "complete" in json.loads(path.read_text(encoding="utf-8"))
        if stated and tool == "tofu":
            raise SystemExit("OpenTofu states whether the plan is complete; review --opentofu.")
        # Without that evidence, the review must not pass as complete.
        code, _ = scan(path)
        if code != (0 if stated else 3):
            raise SystemExit(f"Without options the exit code is {code}.")
        options = () if stated else ("--opentofu",)
        code, found = scan(path, *options)
        _, expected = scan(FIXTURE / "change.plan.json")
        if code or comparable(found) != comparable(expected):
            print(json.dumps(found, indent=2))
            raise SystemExit(f"The review differs from the one of Terraform 1.10.5 (exit code {code}).")

        followed = check_graph(tool, Path(temporary) / "graph")

        if tool == "tofu":
            kept = Path(temporary) / "kept"
            kept.mkdir()
            (kept / "main.tf").write_text(KEPT_OBJECT, encoding="utf-8")
            code, found = scan(plan(tool, kept), "--opentofu")
            if code or found["operation_counts"] != {"forget-then-create": 1}:
                raise SystemExit(f"Unexpected operations: {found['operation_counts']}")
    print(f"PASS: same review for {len(expected['dependency_graph']['nodes'])} resources and "
          f"{len(expected['dependency_graph']['edges'])} dependencies, and {followed} more that "
          "only the graph has.")


if __name__ == "__main__":
    main()
