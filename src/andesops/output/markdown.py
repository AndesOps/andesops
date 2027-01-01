"""Markdown summary for pull requests; adds no analysis of its own."""

import re
from typing import Any

from andesops.output.text import (
    DECISIONS,
    LABELS,
    adjustments,
    count_of,
    details,
    name_of,
    notes,
    summary,
)
from andesops.review.risk import LEVELS

ICONS = {"high": "🔴", "medium": "🟠", "low": "⚪"}


def code(value: str) -> str:
    """Quote text from the plan so that it cannot become links, mentions or HTML."""
    fence = "`" * (max((len(run) for run in re.findall("`+", value)), default=0) + 1)
    pad = " " if "`" in value else ""
    return f"{fence}{pad}{value}{pad}{fence}"


def render(report: dict[str, Any], *, title: str = "AndesOps", max_items: int = 50) -> str:
    risk = report["risk_assessment"]
    counts = risk["counts"]
    lines = [
        f"## {title}: {risk['overall_attention'].upper()}",
        "",
        " · ".join(f"{counts[level]} {level}" for level in LEVELS),
    ]
    if first := summary(risk):
        lines += ["", "### Look first", ""]
        lines += [f"{number}. {ICONS[attention]} **{reason}** {code(rule)}: "
                  f"{code(name)}{others}"
                  for number, (attention, reason, rule, name, others) in enumerate(first, 1)]
    shown = risk["changes"][:max_items]
    for level in LEVELS:
        items = [item for item in shown if item["attention"] == level]
        if not items:
            continue
        if level == "low":
            lines += ["", "<details><summary>⚪ Low</summary>", ""]
            lines += [f"- {code(name_of(item))}: {LABELS[item['operation']]}" for item in items]
            lines += ["", "</details>"]
            continue
        lines += ["", f"### {ICONS[level]} {level.capitalize()}"]
        for item in items:
            lines += ["", f"**{code(name_of(item))}: {LABELS[item['operation']]}**", ""]
            for label, text, rule in details(
                    item, sources="azure_inventory" in report, quote=code):
                prefix = f"**{label}:** " if label else ""
                lines.append(f"- {prefix}{text}{f' {code(rule)}' if rule else ''}")
    if hidden := len(risk["changes"]) - len(shown):
        lines += ["", f"{count_of(hidden, 'more change')} not shown."]
    if policy := _policy(report):
        lines += ["", "### Policy", "", *policy]
    for note in notes(report):
        lines += ["", f"> {note}"]
    return "\n".join([*lines, "", f"**Decision:** {DECISIONS[report['decision']]}", ""])


def _policy(report: dict[str, Any]) -> list[str]:
    policy = report.get("policy")
    if policy is None:
        return []
    lines = [f"- Denied by {code(item['rule'])}: {code(name_of(item))}"
             for item in policy["denied"]]
    if policy["above_threshold"]:
        count = count_of(len(policy["above_threshold"]), "change")
        lines.append(f"- {count} at or above the {policy['fail_on']} threshold")
    lines += [f"- Accepted by {code(item['rule'])}: {code(name_of(item))}"
              for item in policy["accepted"]]
    lines += [f"- Adjusted by {code(name)}: {text}" for name, text in adjustments(policy)]
    lines += [f"- Exception {code(name)} is not active: it expired or the plan has no date"
              for name in policy["inactive_exceptions"]]
    lines += [f"- Critical rule {code(name)} matches no resource in this plan"
              for name in policy["unmatched_critical"]]
    return lines[:50] + (["- More matches are not shown."] if len(lines) > 50 else [])
