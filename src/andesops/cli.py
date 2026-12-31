"""Offline CLI with explicit advisory and blocking behavior."""

import argparse
import json
import sys
from pathlib import Path

from andesops.analysis import analyze
from andesops.plan import PlanError, load_plan
from andesops.risk import LEVELS
from andesops.text import render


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
    scan.add_argument("--format", choices=("json", "text"), default="json",
                      help="Output format; text implies --risk.")
    args = parser.parse_args(argv)
    risk = args.risk or args.fail_on is not None or args.format == "text"
    try:
        plan = load_plan(args.plan, include_dependencies=args.dependencies or args.impact or risk)
    except PlanError as error:
        print(f"AndesOps: {error}", file=sys.stderr)
        return 3
    report = analyze(plan, include_addresses=args.include_addresses, include_impact=args.impact,
                     include_risk=risk)
    blocked = args.fail_on_destructive and any(
        f["rule_id"] == "AO-CHANGE-001" for f in report["findings"])
    if args.fail_on is not None:
        blocking = LEVELS[: LEVELS.index(args.fail_on) + 1]
        counts = report["risk_assessment"]["counts"]
        blocked = blocked or any(counts[level] for level in blocking)
    if report["analysis_status"] == "incomplete":
        code = 3
        decision = "indeterminate"
    elif blocked:
        code = 2
        decision = "blocked_by_policy"
    else:
        code = 0
        decision = (
            "policy_passed" if args.fail_on_destructive or args.fail_on else "advisory")
    report["decision"] = decision
    print(render(report) if args.format == "text"
          else json.dumps(report, indent=2, sort_keys=True))
    return code
