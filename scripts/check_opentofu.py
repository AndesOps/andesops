"""Require the same review for a plan made by OpenTofu as for the one made by Terraform.

Usage: check_opentofu.py [command], where the command is `tofu` by default. It uses only
resources that live in the state file, in a temporary directory.
"""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "terraform-modules"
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


def by_address(value: object, names: dict[int, str]) -> object:
    """Replace positions with names, because each tool can order the resources in its way."""
    if isinstance(value, dict):
        return {key: names.get(item, item) if key.endswith("_index")
                else by_address(item, names) for key, item in value.items()}
    if isinstance(value, list):
        return sorted((by_address(item, names) for item in value),
                      key=lambda item: json.dumps(item, sort_keys=True))
    return value


def comparable(report: dict) -> object:
    names = {node["resource_index"]: node["address"]
             for node in report["dependency_graph"]["nodes"]}
    ignored = ("plan_completeness", "limitations")
    return by_address({key: value for key, value in report.items() if key not in ignored}, names)


def main() -> None:
    tool = sys.argv[1] if len(sys.argv) > 1 else "tofu"
    with tempfile.TemporaryDirectory() as temporary:
        modules = Path(temporary) / "modules"
        shutil.copytree(FIXTURE, modules)
        (modules / "change.plan.json").unlink()
        path = plan(tool, modules)
        if "complete" in json.loads(path.read_text(encoding="utf-8")):
            raise SystemExit("This tool states whether the plan is complete; review --opentofu.")
        code, _ = scan(path)
        if code != 3:
            raise SystemExit(f"Without --opentofu the exit code is {code}, not 3.")
        code, found = scan(path, "--opentofu")
        _, expected = scan(FIXTURE / "change.plan.json")
        if code or comparable(found) != comparable(expected):
            (ROOT / "opentofu-review.json").write_text(json.dumps(found, indent=2))
            raise SystemExit(f"The review differs from the one of Terraform (exit code {code}).")

        kept = Path(temporary) / "kept"
        kept.mkdir()
        (kept / "main.tf").write_text(KEPT_OBJECT, encoding="utf-8")
        code, found = scan(plan(tool, kept), "--opentofu")
        if code or found["operation_counts"] != {"forget-then-create": 1}:
            raise SystemExit(f"Unexpected operations: {found['operation_counts']}")
    print(f"PASS: same review for {len(expected['dependency_graph']['nodes'])} resources and "
          f"{len(expected['dependency_graph']['edges'])} dependencies.")


if __name__ == "__main__":
    main()
