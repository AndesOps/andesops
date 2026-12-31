"""Offline CLI with explicit advisory and blocking behavior."""

import argparse
import json
import sys
from pathlib import Path

from andesops.analysis import analyze
from andesops.plan import PlanError, load_plan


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
                      help="Include advisory root-module dependency evidence.")
    scan.add_argument("--impact", action="store_true",
                      help="Include advisory potential impact and its dependency evidence.")
    args = parser.parse_args(argv)
    try:
        plan = load_plan(args.plan, include_dependencies=args.dependencies or args.impact)
    except PlanError as error:
        print(f"AndesOps: {error}", file=sys.stderr)
        return 3
    report = analyze(plan, include_addresses=args.include_addresses, include_impact=args.impact)
    if report["analysis_status"] == "incomplete":
        code = 3
        decision = "indeterminate"
    elif args.fail_on_destructive and any(
        f["rule_id"] == "AO-CHANGE-001" for f in report["findings"]
    ):
        code = 2
        decision = "blocked_by_policy"
    else:
        code = 0
        decision = "advisory" if not args.fail_on_destructive else "policy_passed"
    report["decision"] = decision
    print(json.dumps(report, indent=2, sort_keys=True))
    return code
