"""Deterministic, intentionally narrow initial change classification."""

from collections import Counter
from functools import partial
from typing import Any

from andesops.inventory.reader import Inventory
from andesops.policy import (
    Policy,
    adjusted,
    critical_resources,
    evaluate,
    unmatched_critical,
)
from andesops.review.connections import MAX_LISTED, Connected, counted, review_cloud
from andesops.review.impact import build_impact
from andesops.review.risk import RECOMMENDATIONS, assess
from andesops.terraform.plan import DESTRUCTIVE, Plan

MANAGEMENT = frozenset({"forget", "create-then-forget", "forget-then-create"})


def _connected(items: tuple[Connected, ...], names: bool) -> dict[str, Any]:
    result: dict[str, Any] = {"count": len(items), "summary": counted(items)}
    if names:
        result["resources"] = [{"kind": item.label, "name": item.name, "evidence": item.evidence}
                               for item in items[:MAX_LISTED]]
    return result


def analyze(
    plan: Plan, *, include_addresses: bool = False, include_impact: bool = False,
    include_risk: bool = False, policy: Policy | None = None,
    inventory: Inventory | None = None,
) -> dict[str, Any]:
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
        ("Azure is compared only for the resources that the plan deletes or replaces."
         if inventory is not None else "No dependency or live infrastructure analysis."
         if plan.dependency_graph is None else "No live infrastructure analysis."),
        "No outage prediction or infrastructure safety certification.",
        ("Only a documented list of Azure settings is evaluated, never reporting their values."
         if include_risk or policy is not None
         else "Resource values and provider-specific attribute changes are not evaluated."),
    ]
    if plan.complete is not True:
        limitations.append("Plan completeness is unconfirmed or false.")
    if plan.complete is None:
        limitations.append("OpenTofu never states it; use --opentofu if it made this plan.")
    if plan.assumed_complete:
        limitations.append("Completeness is assumed: OpenTofu does not record whether -target "
                           "or -exclude left something out.")
    if plan.unsupported:
        limitations.append("Unsupported or deferred plan operations detected.")
    if plan.errored:
        limitations.append("Terraform reported a planning error.")
    incomplete = plan.complete is not True or plan.unsupported or plan.errored
    report: dict[str, Any] = {
        "schema_version": "0.1",
        "analysis_status": "incomplete" if incomplete else "complete_within_scope",
        "plan_completeness": ("assumed" if plan.assumed_complete else "unconfirmed"
                              if plan.complete is None else "stated"),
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
            "schema_version": "0.3",
            "status": "partial" if graph.available else "not_available",
            "scope": "configuration_and_prior_state_evidence",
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
            "unresolved_local_references": graph.unresolved_local_references,
            "unresolved_dependent_count": graph.unresolved_dependent_count,
            "invalid_reference_groups": graph.invalid_reference_groups,
            "budget_exhausted": graph.budget_exhausted,
            "terraform_graph_used": graph.graph_used,
            "limitations": [
                "Plan evidence only; no runtime dependency or outage assertion.",
                "Deposed and ambiguous resources are excluded.",
                "Undeclared resources are included only if the prior state records them.",
                *(["The graph of Terraform has no instances: each one may need fewer resources."]
                  if graph.graph_used else
                  ["References through locals are covered only for resources in the prior state.",
                   "Dynamic blocks, lifecycle rules and provisioners are not covered."]),
                "References to a whole resource or dynamic key cover all of its instances.",
                "Unmatched entries may include redundant attribute traversals.",
                "Missing edges do not prove independence or a safe deployment.",
                "Graph findings are advisory and do not affect the destructive-change gate.",
            ],
        }
    include_risk = include_risk or policy is not None or inventory is not None
    impact = build_impact(plan) if include_impact or include_risk else None
    if include_risk and impact is not None:
        critical = critical_resources(policy, plan) if policy is not None else {}
        cloud = review_cloud(plan, impact, inventory) if inventory is not None else None
        risk = (assess(plan, impact, critical.keys(), partial(adjusted, policy), cloud=cloud)
                if policy is not None else assess(plan, impact, cloud=cloud))
        by_index = {change.index: change for change in plan.changes}
        items: list[dict[str, Any]] = []
        for assessment in risk.assessments:
            item_entry: dict[str, Any] = {
                "resource_index": assessment.resource_index,
                "operation": assessment.operation,
                "attention": assessment.attention,
                # The first signal, which decides the attention.
                "rule_id": assessment.signals[0].rule_id,
                "reason": assessment.signals[0].reason,
                "signals": [
                    {
                        "attention": signal.attention,
                        "rule_id": signal.rule_id,
                        "reason": signal.reason,
                        "recommendation": RECOMMENDATIONS.get(signal.rule_id),
                        "adjusted_from": signal.adjusted_from or None,
                        "adjusted_by": signal.adjusted_by or None,
                        "source": signal.source,
                    }
                    for signal in assessment.signals
                ],
                "action_reason": by_index[assessment.resource_index].action_reason,
                "replacement_attributes": list(
                    by_index[assessment.resource_index].replacement_attributes),
                "direct_dependents": assessment.direct_dependents,
                "total_dependents": assessment.total_dependents,
                "dependents_are_lower_bound": assessment.lower_bound,
            }
            if include_addresses:
                item_entry["address"] = by_index[assessment.resource_index].address
            if cloud is not None and assessment.resource_index in cloud.found:
                found = cloud.found[assessment.resource_index]
                item_entry["azure"] = {
                    "used_by": _connected(found.users, include_addresses),
                    "contains": _connected(found.inside, include_addresses),
                    "uses": _connected(found.uses, include_addresses),
                    "reachable_by": _connected(found.reach, include_addresses),
                }
            items.append(item_entry)
        report["risk_assessment"] = {
            "schema_version": "0.2",
            "overall_attention": risk.overall,
            "plan_incomplete": incomplete,
            "counts": risk.counts,
            "changes": items,
            "limitations": [
                "Attention orders human review; it is not a probability, score or prediction.",
                "Rules use operations, observed dependents, Azure types and some Azure settings.",
                "Environments count only if a policy marks them; other values are not considered.",
                "Recommendations are general advice; AndesOps did not check any of them.",
                "Low attention does not mean that a change is safe.",
            ],
        }
        if cloud is not None and inventory is not None:
            report["azure_inventory"] = {
                "schema_version": "0.1",
                "resource_count": len(inventory.resources),
                "compared_resources": len(cloud.found),
                "missing_resources": list(cloud.missing),
                "limitations": [
                    "It has only what the account that saved it can read, at that moment.",
                    "A connection is a reference, an address of Azure or a role of an identity.",
                    "Azure does not know passwords or addresses that an application keeps inside.",
                ],
            }
        if policy is not None:
            result = evaluate(policy, plan, risk)

            def matched(index: int, **extra: str) -> dict[str, Any]:
                entry: dict[str, Any] = {"resource_index": index, **extra}
                if include_addresses:
                    entry["address"] = by_index[index].address
                return entry

            report["policy"] = {
                "schema_version": "0.1",
                "fail_on": result.fail_on,
                "blocked": result.blocked,
                "denied": [matched(m.resource_index, rule=m.rule) for m in result.denied],
                "above_threshold": [matched(index) for index in result.above_threshold],
                "accepted": [matched(m.resource_index, rule=m.rule) for m in result.accepted],
                "inactive_exceptions": list(result.inactive_exceptions),
                "critical": [matched(item.resource_index, rule=critical[item.resource_index])
                             for item in risk.assessments if item.resource_index in critical],
                "adjusted": [
                    matched(item.resource_index, rule=signal.adjusted_by, rule_id=signal.rule_id,
                            usual_attention=signal.adjusted_from, attention=signal.attention)
                    for item in risk.assessments for signal in item.signals
                    if signal.adjusted_by],
                "unmatched_critical": list(unmatched_critical(policy, plan)),
            }
    if include_impact and impact is not None:
        by_index = {change.index: change for change in plan.changes}
        seeds: list[dict[str, Any]] = []
        affected_indices: set[int] = set()
        pair_count = 0
        for seed in impact.seeds:
            affected: list[dict[str, Any]] = []
            for item in seed.affected:
                target = by_index[item.resource_index]
                affected_indices.add(item.resource_index)
                pair_count += 1
                entry: dict[str, Any] = {
                    "resource_index": item.resource_index,
                    "operation": target.operation,
                    "distance": item.distance,
                    "relationship": "direct" if item.distance == 1 else "transitive",
                    "evidence_path": [
                        {
                            "dependency_index": edge.dependency_index,
                            "dependent_index": edge.dependent_index,
                            "evidence": list(edge.evidence),
                        }
                        for edge in item.path
                    ],
                }
                if include_addresses:
                    entry["address"] = target.address
                affected.append(entry)
            seed_entry: dict[str, Any] = {
                "resource_index": seed.resource_index,
                "operation": seed.operation,
                "status": "partial" if seed.mapped else "not_mapped",
                "depth_limited": seed.depth_limited,
                "budget_limited": seed.budget_limited,
                "potentially_affected": affected,
            }
            if include_addresses:
                seed_entry["address"] = by_index[seed.resource_index].address
            seeds.append(seed_entry)
        report["impact_analysis"] = {
            "schema_version": "0.1",
            "status": "partial" if impact.available else "not_available",
            "scope": "observed_configuration_reachability",
            "plan_incomplete": incomplete,
            "graph_budget_exhausted": graph.budget_exhausted if graph is not None else False,
            "cycle_observed": impact.cycle_observed,
            "seed_count": impact.seed_count,
            "reported_seed_count": len(seeds),
            "mapped_reported_seed_count": sum(seed.mapped for seed in impact.seeds),
            "unmapped_seed_count": impact.unmapped_seed_count,
            "omitted_seed_count": impact.omitted_seed_count,
            "affected_pair_count": pair_count,
            "unique_potentially_affected_resource_count": len(affected_indices),
            "traversal_steps": impact.traversal_steps,
            "budget_exhausted": impact.budget_exhausted,
            "depth_limited": any(seed.depth_limited for seed in impact.seeds),
            "seeds": seeds,
            "limitations": [
                "Reachability over partial configuration evidence, not confirmed runtime impact.",
                "Only managed create, update, delete, replacement and forget operations are seeds.",
                "Forget changes affect ownership and do not assert resource destruction.",
                "One deterministic shortest observed path per seed and target is reported.",
                "Other paths, unmapped resources and unobserved dependencies may exist.",
                "Zero reported targets does not imply safety or independence.",
                "No risk scores, outage probabilities or new blocking policies are produced.",
            ],
        }
    return report
