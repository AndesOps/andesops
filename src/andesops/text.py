"""Human-readable summary of an existing report; adds no analysis of its own."""

from typing import Any

LABELS = {
    "create": "create", "update": "update", "delete": "delete", "forget": "forget",
    "create-then-forget": "create, then forget",
    "replace-delete-first": "replace (delete first)",
    "replace-create-first": "replace (create first)",
}
DECISIONS = {
    "advisory": "ADVISORY (no policy selected)",
    "policy_passed": "PASSED the selected policy; this does not certify a safe deployment",
    "blocked_by_policy": "BLOCKED by the selected policy",
    "indeterminate": "INDETERMINATE: the plan is incomplete or unsupported",
}
MAX_ITEMS = 50


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def render(report: dict[str, Any]) -> str:
    risk = report["risk_assessment"]
    counts = risk["counts"]
    lines = [
        "AndesOps change review",
        "",
        f"  Overall attention: {risk['overall_attention'].upper()}",
        "  Changes: " + ", ".join(f"{counts[level]} {level}" for level in counts),
    ]
    notable = [item for item in risk["changes"] if item["attention"] != "low"]
    for level in ("high", "medium"):
        items = [item for item in notable[:MAX_ITEMS] if item["attention"] == level]
        if items:
            lines += ["", level.upper()]
        for item in items:
            name = item.get("address", f"resource #{item['resource_index']}")
            lines += [f"  - {name}: {LABELS[item['operation']]}",
                      f"    {item['reason']} [{item['rule_id']}]"]
    if len(notable) > MAX_ITEMS:
        lines += ["", f"  {_count(len(notable) - MAX_ITEMS, 'more change')} in the JSON report."]
    if counts["low"]:
        lines += ["", f"LOW: {_count(counts['low'], 'change')}, listed in the JSON report."]
    unresolved = report["dependency_graph"]["unresolved_dependent_count"]
    if unresolved:
        lines += [
            "",
            f"Note: {_count(unresolved, 'new resource')} may have dependencies that could not be "
            "followed, because they go through locals.",
        ]
    if notable and "address" not in notable[0]:
        lines += ["", "Use --include-addresses to show resource names."]
    return "\n".join([*lines, "", f"Decision: {DECISIONS[report['decision']]}"])
