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
CAUSES = {
    "replace_because_tainted": "Terraform marked it as tainted.",
    "replace_by_request": "The replacement was requested with -replace.",
    "replace_by_triggers": "A replace_triggered_by rule was activated.",
    "delete_because_no_resource_config": "It is no longer in the configuration.",
    "delete_because_no_module": "Its module, or this instance of it, is no longer configured.",
    "delete_because_wrong_repetition": "Its use of count or for_each changed.",
    "delete_because_count_index": "Its index is outside the new count.",
    "delete_because_each_key": "Its key is no longer in for_each.",
    "delete_because_no_move_target": "It was moved to an address that is not declared.",
}
MAX_ITEMS = 50


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def _name(item: dict[str, Any]) -> str:
    return str(item.get("address", f"resource #{item['resource_index']}"))


def _details(item: dict[str, Any]) -> list[str]:
    lines = [f"    {signal['reason']} [{signal['rule_id']}]" for signal in item["signals"]]
    if item["action_reason"] == "replace_because_cannot_update" and item["replacement_attributes"]:
        attributes = ", ".join(item["replacement_attributes"])
        lines.append(f"    Cause: {attributes} cannot be changed in place.")
    elif item["action_reason"] in CAUSES:
        lines.append(f"    Cause: {CAUSES[item['action_reason']]}")
    lines += [f"    Check: {signal['recommendation']}"
              for signal in item["signals"] if signal["recommendation"]]
    return lines


def _policy(policy: dict[str, Any]) -> list[str]:
    lines = [f"  - Denied by \"{item['rule']}\": {_name(item)}" for item in policy["denied"]]
    if policy["above_threshold"]:
        count = _count(len(policy["above_threshold"]), "change")
        lines.append(f"  - {count} at or above the {policy['fail_on']} threshold")
    lines += [f"  - Accepted by \"{item['rule']}\": {_name(item)}" for item in policy["accepted"]]
    lines += [f"  - Exception \"{name}\" is not active: it expired or the plan has no date"
              for name in policy["inactive_exceptions"]]
    return ["", "POLICY", *lines] if lines else []


def render(report: dict[str, Any]) -> str:
    risk = report["risk_assessment"]
    counts = risk["counts"]
    lines = [
        "AndesOps change review",
        "",
        f"  Overall attention: {risk['overall_attention'].upper()}",
        "  Changes: " + ", ".join(f"{counts[level]} {level}" for level in counts),
    ]
    shown = risk["changes"][:MAX_ITEMS]
    for level in counts:
        items = [item for item in shown if item["attention"] == level]
        if items:
            lines += ["", level.upper()]
        for item in items:
            lines.append(f"  - {_name(item)}: {LABELS[item['operation']]}")
            if level != "low":
                lines += _details(item)
    if hidden := len(risk["changes"]) - len(shown):
        lines += ["", f"{_count(hidden, 'more change')} not shown; use --format json to see all."]
    lines += _policy(report["policy"]) if "policy" in report else []
    unresolved = report["dependency_graph"]["unresolved_dependent_count"]
    if unresolved:
        lines += [
            "",
            f"Note: {_count(unresolved, 'new resource')} may have dependencies that could not be "
            "followed, because they go through locals.",
        ]
    if shown and "address" not in shown[0]:
        lines += ["", "Use --include-addresses to show resource names."]
    return "\n".join([*lines, "", f"Decision: {DECISIONS[report['decision']]}"])
