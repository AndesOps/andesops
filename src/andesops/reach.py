"""What a network control acts on, which is not always what depends on it.

A security rule belongs to a security group, and an association applies the group to a
subnet. The subnet depends on neither, although changing the rule affects it.
"""

from collections import defaultdict

from andesops.dependencies import resource_type
from andesops.plan import Plan

MAX_STEPS = 200_000


def _pairs(text: str) -> dict[str, frozenset[str]]:
    return {f"azurerm_{line.split()[0]}": frozenset(f"azurerm_{name}" for name in line.split()[1:])
            for line in text.strip().splitlines()}


# A part, and the resource whose behavior it defines.
PARTS = _pairs("""
network_security_rule network_security_group
route route_table
virtual_hub_route_table_route virtual_hub_route_table
firewall_application_rule_collection firewall
firewall_nat_rule_collection firewall
firewall_network_rule_collection firewall
firewall_policy_rule_collection_group firewall_policy
private_dns_resolver_forwarding_rule private_dns_resolver_dns_forwarding_ruleset
cosmosdb_postgresql_firewall_rule cosmosdb_postgresql_cluster
horizondb_firewall_rule horizondb_cluster
mongo_cluster_firewall_rule mongo_cluster
mssql_firewall_rule mssql_server
mssql_outbound_firewall_rule mssql_server
mssql_virtual_network_rule mssql_server
mysql_flexible_server_firewall_rule mysql_flexible_server
postgresql_flexible_server_firewall_rule postgresql_flexible_server
redis_firewall_rule redis_cache
storage_account_network_rules storage_account
synapse_firewall_rule synapse_workspace
""")

# An association, and the resource that receives the control it applies.
JOINS = _pairs("""
subnet_network_security_group_association subnet
subnet_route_table_association subnet
subnet_nat_gateway_association subnet
network_interface_security_group_association network_interface
nat_gateway_public_ip_association nat_gateway
nat_gateway_public_ip_prefix_association nat_gateway
private_dns_resolver_virtual_network_link virtual_network
""")

_ACTS_ON = PARTS | JOINS


class Reach:
    """Follows controls to the resources that they act on, and to their dependents."""

    def __init__(self, plan: Plan) -> None:
        self.kinds = {change.index: resource_type(change.address) for change in plan.changes}
        self.dependencies: dict[int, list[int]] = defaultdict(list)
        self.dependents: dict[int, list[int]] = defaultdict(list)
        graph = plan.dependency_graph
        for edge in graph.edges if graph is not None else ():
            self.dependencies[edge.dependent_index].append(edge.dependency_index)
            self.dependents[edge.dependency_index].append(edge.dependent_index)
        self._cache: dict[int, frozenset[int]] = {}
        self._steps = 0

    def _targets(self, index: int) -> list[int]:
        kinds = _ACTS_ON.get(self.kinds[index], frozenset())
        return [item for item in self.dependencies[index] if self.kinds[item] in kinds]

    def _walk(self, start: int) -> frozenset[int] | None:
        if start in self._cache:
            return self._cache[start]
        seen, pending = {start}, [start]
        while pending:
            current = pending.pop()
            # Other controls of the same resource depend on it, but this one does not change them.
            following = [item for item in self.dependents[current]
                         if self.kinds[current] not in _ACTS_ON.get(self.kinds[item], ())]
            if self.kinds[current] in JOINS:
                following += self._targets(current)
            self._steps += len(self.dependents[current]) + len(self.dependencies[current])
            if self._steps > MAX_STEPS:
                return None
            for item in following:
                if item not in seen:
                    seen.add(item)
                    pending.append(item)
        self._cache[start] = frozenset(seen)
        return self._cache[start]

    def of(self, index: int) -> frozenset[int] | None:
        """Everything that the change can act on, or None if the plan is too large."""
        found: set[int] = set()
        for start in (index, *self._targets(index)):
            reached = self._walk(start)
            if reached is None:
                return None
            found |= reached
        return frozenset(found - {index})
