"""Human-readable summary of an existing report; adds no analysis of its own."""

from collections import Counter
from collections.abc import Callable
from typing import Any

from andesops.review.risk import LEVELS
from andesops.rules.explain import RULES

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
# A summary helps when there is more to read than what fits on a screen.
SUMMARY_FROM, SUMMARY_SIZE = 6, 3
MAX_NAMES = 5
EVIDENCE = {"reference": "", "inside": "", "address": " (by its address)",
            "role": " (by a role)", "container": " (by a role on what contains it)",
            "group": " (by a role on its resource group)",
            "subscription": " (by a role on its subscription)"}
SOURCES = {"plan": "Seen in the plan", "azure": "Seen in Azure"}


def count_of(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def name_of(item: dict[str, Any]) -> str:
    return str(item.get("address", f"resource #{item['resource_index']}"))


def details(
    item: dict[str, Any], *, sources: bool = False, quote: Callable[[str], str] = str,
) -> list[tuple[str, str, str]]:
    """Explain one change as (label, text, rule); label and rule can be empty."""
    lines = [(SOURCES[signal["source"]] if sources else "", signal["reason"], signal["rule_id"])
             for signal in item["signals"]]
    for key, label in (("used_by", "Used by"), ("contains", "Contains"),
                       ("uses", "Also connected to"), ("reachable_by", "Could also use it")):
        found = item.get("azure", {}).get(key, {"count": 0})
        if "resources" in found and found["count"]:
            names = ", ".join(f"{one['kind']} {quote(one['name'])}{EVIDENCE[one['evidence']]}"
                              for one in found["resources"][:MAX_NAMES])
            hidden = found["count"] - MAX_NAMES
            lines.append((label, names + (f" and {hidden} more" if hidden > 0 else ""), ""))
        elif key in ("uses", "reachable_by") and found["count"]:
            # The reasons above already count the others.
            lines.append((label, found["summary"], ""))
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


def summary(risk: dict[str, Any]) -> list[tuple[str, str, str, str, str]]:
    """The main reasons of a long review: (attention, reason, rule, a change, other changes).

    Changes with the same main reason count as one. Critical resources go first, then the
    reasons that know the type of the resource, and then the ones with more changes.
    """
    changes = [item for item in risk["changes"] if item["attention"] != "low"]
    if len(changes) < SUMMARY_FROM:
        return []
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for item in changes:
        rules = [signal["rule_id"] for signal in item["signals"]
                 if signal["attention"] == item["attention"]]
        rule = "AO-RISK-009" if "AO-RISK-009" in rules else rules[0]
        groups.setdefault((item["attention"], rule), []).append(item)

    def order(entry: tuple[tuple[str, str], list[dict[str, Any]]]) -> tuple[int, int, int]:
        (attention, rule), items = entry
        kind = 0 if rule == "AO-RISK-009" else 2 if rule.startswith("AO-RISK") else 1
        return LEVELS.index(attention), kind, -len(items)

    result = []
    for (attention, rule), items in sorted(groups.items(), key=order)[:SUMMARY_SIZE]:
        others = f" and {count_of(len(items) - 1, 'more change')}" if len(items) > 1 else ""
        result.append((attention, RULES[rule].title, rule, name_of(items[0]), others))
    return result


def notes(report: dict[str, Any]) -> list[str]:
    result = []
    if report["plan_completeness"] == "unconfirmed":
        result.append("Note: the plan does not say whether it is complete. OpenTofu never does; "
                      "if it made this plan, use --opentofu.")
    elif report["plan_completeness"] == "assumed":
        result.append("Note: OpenTofu does not record whether -target or -exclude left "
                      "something out of the plan.")
    graph = report["dependency_graph"]
    if unresolved := graph["unresolved_dependent_count"]:
        result.append(
            f"Note: {count_of(unresolved, 'new resource')} may have dependencies that could not be "
            "followed, because they go through locals."
            + ("" if graph["terraform_graph_used"] else " Use --graph to follow them."))
    if inventory := report.get("azure_inventory"):
        if missing := len(inventory["missing_resources"]):
            what = (f"{count_of(missing, 'resource')} that the plan deletes or replaces "
                    f"{'is' if missing == 1 else 'are'}")
            result.append(f"Note: {what} not in the Azure inventory, so what uses "
                          f"{'it' if missing == 1 else 'them'} there is unknown.")
        result.append("Note: the Azure inventory has only what the account that saved it can "
                      "read.")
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
    if first := summary(risk):
        lines += ["", "LOOK FIRST"]
        lines += [f"  {number}. {reason} [{rule}]\n     {name}{others}"
                  for number, (_, reason, rule, name, others) in enumerate(first, start=1)]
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
                    for label, text, rule in details(item, sources="azure_inventory" in report)]
    if hidden := len(risk["changes"]) - len(shown):
        lines += ["", f"{count_of(hidden, 'more change')} not shown; use --format json to see all."]
    lines += _policy(report["policy"]) if "policy" in report else []
    for note in notes(report):
        lines += ["", note]
    return "\n".join([*lines, "", f"Decision: {DECISIONS[report['decision']]}"])
