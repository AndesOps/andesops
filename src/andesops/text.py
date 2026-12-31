"""Human-readable summary of an existing report; adds no analysis of its own."""

from collections import Counter
from typing import Any

from andesops.risk import LEVELS

LABELS = {
    "create": "create", "update": "update", "delete": "delete", "forget": "forget",
    "create-then-forget": "create, then forget",
    "forget-then-create": "forget, then create",
    "replace-delete-first": "replace (delete first)",
    "replace-create-first": "replace (create first)",
}
DECISIONS = {
    "advisory": "ADVISORY (nothing selected to block)",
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


def count_of(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def name_of(item: dict[str, Any]) -> str:
    return str(item.get("address", f"resource #{item['resource_index']}"))


def details(item: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Explain one change as (label, text, rule); label and rule can be empty."""
    lines = [("", signal["reason"], signal["rule_id"]) for signal in item["signals"]]
    reason = item["action_reason"]
    if reason == "replace_because_cannot_update" and item["replacement_attributes"]:
        attributes = ", ".join(item["replacement_attributes"])
        lines.append(("Cause", f"{attributes} cannot be changed in place.", ""))
    elif reason in CAUSES:
        lines.append(("Cause", CAUSES[reason], ""))
    # Two reasons of the same rule share their recommendation.
    lines += [("Check", text, "") for text in dict.fromkeys(
        signal["recommendation"] for signal in item["signals"]) if text]
    return lines


def notes(report: dict[str, Any]) -> list[str]:
    result = []
    if report["plan_completeness"] == "unconfirmed":
        result.append("Note: the plan does not say whether it is complete. OpenTofu never does; "
                      "if it made this plan, use --opentofu.")
    elif report["plan_completeness"] == "assumed":
        result.append("Note: OpenTofu does not record whether -target or -exclude left "
                      "something out of the plan.")
    if unresolved := report["dependency_graph"]["unresolved_dependent_count"]:
        result.append(
            f"Note: {count_of(unresolved, 'new resource')} may have dependencies that could not be "
            "followed, because they go through locals.")
    changes = report["risk_assessment"]["changes"]
    if changes and "address" not in changes[0]:
        result.append("Resource names are hidden; include addresses to show them.")
    return result


def adjustments(policy: dict[str, Any]) -> list[tuple[str, str]]:
    """What the team changed, as (name of its rule, explanation)."""
    counts = Counter((item["rule"], item["rule_id"], item["usual_attention"], item["attention"])
                     for item in policy["adjusted"])
    return [(name, f"{rule} is {now} instead of {usual} in {count_of(count, 'change')}")
            for (name, rule, usual, now), count in counts.items()]


def _policy(policy: dict[str, Any]) -> list[str]:
    lines = [f"  - Denied by \"{item['rule']}\": {name_of(item)}" for item in policy["denied"]]
    if policy["above_threshold"]:
        count = count_of(len(policy["above_threshold"]), "change")
        lines.append(f"  - {count} at or above the {policy['fail_on']} threshold")
    lines += [f"  - Accepted by \"{item['rule']}\": {name_of(item)}" for item in policy["accepted"]]
    lines += [f"  - Adjusted by \"{name}\": {text}" for name, text in adjustments(policy)]
    lines += [f"  - Exception \"{name}\" is not active: it expired or the plan has no date"
              for name in policy["inactive_exceptions"]]
    lines += [f"  - Critical rule \"{name}\" matches no resource in this plan"
              for name in policy["unmatched_critical"]]
    return ["", "POLICY", *lines] if lines else []


def render(report: dict[str, Any]) -> str:
    risk = report["risk_assessment"]
    counts = risk["counts"]
    lines = [
        "AndesOps change review",
        "",
        f"  Overall attention: {risk['overall_attention'].upper()}",
        "  Changes: " + ", ".join(f"{counts[level]} {level}" for level in LEVELS),
    ]
    shown = risk["changes"][:MAX_ITEMS]
    for level in LEVELS:
        items = [item for item in shown if item["attention"] == level]
        if items:
            lines += ["", level.upper()]
        for item in items:
            lines.append(f"  - {name_of(item)}: {LABELS[item['operation']]}")
            if level != "low":
                lines += [
                    f"    {f'{label}: ' if label else ''}{text}{f' [{rule}]' if rule else ''}"
                    for label, text, rule in details(item)]
    if hidden := len(risk["changes"]) - len(shown):
        lines += ["", f"{count_of(hidden, 'more change')} not shown; use --format json to see all."]
    lines += _policy(report["policy"]) if "policy" in report else []
    for note in notes(report):
        lines += ["", note]
    return "\n".join([*lines, "", f"Decision: {DECISIONS[report['decision']]}"])
