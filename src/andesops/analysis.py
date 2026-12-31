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
        ("No dependency or live infrastructure analysis."
         if plan.dependency_graph is None else "No live infrastructure analysis."),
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
    report: dict[str, Any] = {
        "schema_version": "0.1",
        "analysis_status": "incomplete" if incomplete else "complete_within_scope",
        "resource_count": len(plan.changes),
        "operation_counts": dict(sorted(counts.items())),
        "unknown_value_resources": sum(c.unknown_values for c in plan.changes),
        "moved_resources": sum(c.moved for c in plan.changes),
        "findings": findings,
        "limitations": limitations,
    }

    graph = plan.dependency_graph
    if graph is not None:
        by_index = {change.index: change for change in plan.changes}
        nodes = []
        for index in graph.nodes:
            change = by_index[index]
            node: dict[str, Any] = {
                "resource_index": index,
                "operation": change.operation,
            }
            if include_addresses:
                node["address"] = change.address
            nodes.append(node)
        report["dependency_graph"] = {
            "schema_version": "0.1",
            "status": "partial" if graph.available else "not_available",
            "scope": "root_singleton_configuration_evidence",
            "plan_incomplete": incomplete,
            "nodes": nodes,
            "edges": [
                {
                    "dependent_index": edge.dependent_index,
                    "dependency_index": edge.dependency_index,
                    "evidence": list(edge.evidence),
                }
                for edge in graph.edges
            ],
            "unmapped_resource_count": len(plan.changes) - len(graph.nodes),
            "unresolved_reference_groups": graph.unresolved_reference_groups,
            "unmatched_reference_entries": graph.unmatched_reference_entries,
            "invalid_reference_groups": graph.invalid_reference_groups,
            "budget_exhausted": graph.budget_exhausted,
            "limitations": [
                "Configuration evidence only; no runtime dependency or outage assertion.",
                "Indexed, moved, deposed, ambiguous and child-module resources are excluded.",
                "Locals, variables, module outputs and dynamic blocks are not resolved.",
                "Unmatched entries may include redundant attribute traversals.",
                "Missing edges do not prove independence or a safe deployment.",
                "Graph findings are advisory and do not affect the destructive-change gate.",
            ],
        }
    return report
