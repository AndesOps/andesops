"""Deterministic, intentionally narrow initial change classification."""

from collections import Counter
from typing import Any

from andesops.plan import Plan

DESTRUCTIVE = frozenset({"delete", "replace-delete-first", "replace-create-first"})
MANAGEMENT = frozenset({"forget", "create-then-forget"})


def analyze(plan: Plan, *, include_addresses: bool = False) -> dict[str, Any]:
    counts = Counter(change.operation for change in plan.changes)
    findings: list[dict[str, Any]] = []
    for change in plan.changes:
        rule: str | None = None
        if change.operation in DESTRUCTIVE:
            rule = "AO-CHANGE-001"
        elif change.operation in MANAGEMENT:
            rule = "AO-CHANGE-002"
        if rule is None:
            continue
        finding: dict[str, Any] = {
            "rule_id": rule,
            "resource_index": change.index,
            "operation": change.operation,
            "severity": "review",
        }
        if include_addresses:
            finding["address"] = change.address
        findings.append(finding)
    limitations = [
        "No dependency or live infrastructure analysis.",
        "No outage prediction or infrastructure safety certification.",
        "Resource values and provider-specific attribute changes are not evaluated.",
    ]
    if plan.complete is not True:
        limitations.append("Plan completeness is unconfirmed or false.")
    if plan.unsupported:
        limitations.append("Unsupported or deferred plan operations detected.")
    if plan.errored:
        limitations.append("Terraform reported a planning error.")
    incomplete = plan.complete is not True or plan.unsupported or plan.errored
    return {
        "schema_version": "0.1",
        "analysis_status": "incomplete" if incomplete else "complete_within_scope",
        "resource_count": len(plan.changes),
        "operation_counts": dict(sorted(counts.items())),
        "unknown_value_resources": sum(c.unknown_values for c in plan.changes),
        "moved_resources": sum(c.moved for c in plan.changes),
        "findings": findings,
        "limitations": limitations,
    }
