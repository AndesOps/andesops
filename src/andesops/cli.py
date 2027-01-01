"""Offline CLI with explicit advisory and blocking behavior."""

import argparse
import io
import json
import sys
from dataclasses import replace
from pathlib import Path

from andesops.analysis import analyze
from andesops.init import init
from andesops.inventory.azure_cli import save
from andesops.inventory.query import request
from andesops.inventory.reader import InventoryError, load_inventory
from andesops.output import markdown, text
from andesops.policy import Policy, PolicyError, load_policy
from andesops.rules.explain import explain, listing
from andesops.terraform.graph_file import GraphError, load_graph
from andesops.terraform.plan import PlanError, load_plan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="andesops")
    subcommands = parser.add_subparsers(dest="command", required=True)
    scan = subcommands.add_parser("scan", help="Analyze Terraform plan JSON locally.")
    scan.add_argument("--plan", required=True, type=Path)
    scan.add_argument("--include-addresses", action="store_true",
                      help="Include resource addresses; may reveal sensitive identifiers.")
    scan.add_argument("--fail-on-destructive", action="store_true",
                      help="Fail for deletion or replacement.")
    scan.add_argument("--dependencies", action="store_true",
                      help="Include advisory dependency evidence.")
    scan.add_argument("--impact", action="store_true",
                      help="Include advisory potential impact and its dependency evidence.")
    scan.add_argument("--risk", action="store_true",
                      help="Include the review priority of each change and its reason.")
    scan.add_argument("--fail-on", choices=("high", "medium"),
                      help="Fail if any change needs at least this attention; implies --risk.")
    scan.add_argument("--format", choices=("json", "text", "markdown"), default="json",
                      help="Output format; text and markdown imply --risk.")
    scan.add_argument("--policy", type=Path,
                      help="TOML file with what is critical and what blocks; implies --risk.")
    scan.add_argument("--opentofu", action="store_true",
                      help="The plan was made by OpenTofu, or by Terraform before 1.8, without "
                           "-target or -exclude; they do not record whether a plan is complete.")
    scan.add_argument("--inventory", type=Path, action="append", metavar="FILE",
                      help="What exists in Azure, saved with andesops inventory; "
                           "repeat it for each page. Implies --risk.")
    scan.add_argument("--graph", type=Path, metavar="FILE",
                      help="The output of terraform graph for the same configuration, to follow "
                           "the dependencies that the plan leaves out. Implies --dependencies.")
    saved = subcommands.add_parser(
        "inventory", help="Save what exists in Azure, or write the request that asks for it.")
    saved.add_argument("--save", type=Path, metavar="FILE",
                       help="Ask with your Azure CLI session, which only reads, and save the "
                            "answer. Without it, the request is written and nothing is sent.")
    saved.add_argument("--skip", type=int, default=0, metavar="N",
                       help="Skip the first N resources, to ask for the next page.")
    about = subcommands.add_parser("explain", help="Say why a rule matters and what to check.")
    about.add_argument("rule", nargs="?", help="Such as AO-AZURE-101; without it, list them all.")
    first = subcommands.add_parser("init", help="Write the first policy from three questions.")
    first.add_argument("--output", type=Path, default=Path("andesops.toml"),
                       help="File to create; an existing one is never changed.")
    args = parser.parse_args(argv)
    if args.command == "init":
        return init(args.output, input)
    if args.command == "inventory":
        if args.skip < 0:
            parser.error("--skip cannot be negative")
        if args.save is None:
            print(request(args.skip))
            return 0
        if args.skip:
            parser.error("--save asks for every page; do not use --skip")
        try:
            count = save(args.save)
        except InventoryError as error:
            print(f"AndesOps: {error}", file=sys.stderr)
            return 3
        print(f"The inventory has {count} resources and roles. It "
              "contains names of your infrastructure: do not publish it.")
        return 0
    if args.command == "explain":
        answer = listing() if args.rule is None else explain(args.rule)
        if answer is None:
            print("AndesOps: that rule does not exist; andesops explain lists them all.",
                  file=sys.stderr)
            return 3
        print(answer)
        return 0
    try:
        policy = load_policy(args.policy) if args.policy is not None else None
        if args.fail_on is not None:
            # The strictest threshold wins, so the flag never weakens the file.
            base = policy or Policy()
            stricter = "medium" if "medium" in (args.fail_on, base.fail_on) else "high"
            policy = replace(base, fail_on=stricter)
        inventory = load_inventory(args.inventory) if args.inventory else None
        risk = (args.risk or policy is not None or inventory is not None
                or args.format != "json")
        plan = load_plan(args.plan, include_dependencies=(args.dependencies or args.impact or risk
                                               or args.graph is not None),
                         opentofu=args.opentofu, include_cloud_ids=inventory is not None,
                         graph_file=load_graph(args.graph) if args.graph is not None else None)
    except (PlanError, PolicyError, InventoryError, GraphError) as error:
        print(f"AndesOps: {error}", file=sys.stderr)
        return 3
    report = analyze(plan, include_addresses=args.include_addresses, include_impact=args.impact,
                     include_risk=risk, policy=policy, inventory=inventory)
    blocked = args.fail_on_destructive and any(
        f["rule_id"] == "AO-CHANGE-001" for f in report["findings"])
    blocked = blocked or (policy is not None and report["policy"]["blocked"])
    if report["analysis_status"] == "incomplete":
        code = 3
        decision = "indeterminate"
    elif blocked:
        code = 2
        decision = "blocked_by_policy"
    else:
        code = 0
        decision = "policy_passed" if args.fail_on_destructive or (
            policy is not None and policy.blocks) else "advisory"
    report["decision"] = decision
    # When Windows saves the output in a file, its encoding has no place for some symbols.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(encoding="utf-8")
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(text.render(report) if args.format == "text" else markdown.render(report))
    return code
