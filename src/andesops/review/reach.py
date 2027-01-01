"""What a network control acts on, which is not always what depends on it.

A security rule belongs to a security group, and an association applies the group to a
subnet. The subnet depends on neither, although changing the rule affects it.
"""

from collections import defaultdict

from andesops.terraform.dependencies import resource_type
from andesops.terraform.plan import Plan

MAX_STEPS = 200_000


def _pairs(text: str, provider: str = "azurerm") -> dict[str, frozenset[str]]:
    rows = (line.split() for line in text.strip().splitlines())
    return {f"{provider}_{row[0]}": frozenset(f"{provider}_{name}" for name in row[1:])
            for row in rows}


def _types(text: str) -> frozenset[str]:
    return frozenset(f"azurerm_{name}" for name in text.split())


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
virtual_network_gateway_connection virtual_network_gateway
lb_backend_address_pool_address lb_backend_address_pool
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
""") | _pairs("""
application_app_role application application_registration
application_certificate application application_registration
application_fallback_public_client application application_registration
application_federated_identity_credential application application_registration
application_flexible_federated_identity_credential application application_registration
application_identifier_uri application application_registration
application_optional_claims application application_registration
application_password application application_registration
application_permission_scope application application_registration
application_redirect_uris application application_registration
service_principal_certificate service_principal
service_principal_claims_mapping_policy_assignment service_principal
service_principal_password service_principal
service_principal_token_signing_certificate service_principal
""", "azuread")

# An association, and the resource that receives the control it applies. The traffic between
# networks, and the one that a load balancer distributes, is received in the same way.
JOINS = _pairs("""
subnet_network_security_group_association subnet
subnet_route_table_association subnet
subnet_nat_gateway_association subnet
network_interface_security_group_association network_interface
network_interface_application_security_group_association network_interface
network_interface_backend_address_pool_association network_interface
network_interface_nat_rule_association network_interface
network_interface_application_gateway_backend_address_pool_association network_interface
nat_gateway_public_ip_association nat_gateway
nat_gateway_public_ip_prefix_association nat_gateway
private_dns_resolver_virtual_network_link virtual_network
private_dns_zone_virtual_network_link virtual_network
virtual_network_peering virtual_network
databricks_virtual_network_peering virtual_network
virtual_hub_connection virtual_network
lb_rule lb_backend_address_pool
lb_outbound_rule lb_backend_address_pool
lb_nat_rule lb_backend_address_pool
cdn_frontdoor_route cdn_frontdoor_origin_group
""") | _pairs("""
app_role_assignment service_principal
group_member group group_without_members
privileged_access_group_assignment_schedule group group_without_members
service_principal_delegated_permission_grant service_principal
""", "azuread")

# They act on this resource, but not on everything that uses it: one DNS record does not
# change the others, and one rule of a load balancer only affects its own backends.
MEMBERS = _pairs("""
lb_rule lb
lb_outbound_rule lb
lb_nat_rule lb
lb_probe lb
traffic_manager_azure_endpoint traffic_manager_profile
cdn_frontdoor_route cdn_frontdoor_endpoint
cdn_frontdoor_origin cdn_frontdoor_origin_group
""") | {f"azurerm_{scope}dns_{kind}_record": frozenset({f"azurerm_{scope}dns_zone"})
        for scope, names in (("", "a aaaa caa cname mx ns ptr srv txt"),
                             ("private_", "a aaaa cname mx ptr srv txt"))
        for kind in names.split()}

# They lead traffic to whatever service they refer to.
POINTERS = frozenset(name for name in MEMBERS if name.endswith("_record")) | _types(
    "private_endpoint traffic_manager_azure_endpoint cdn_frontdoor_origin") | {
    "azapi_update_resource", "azapi_resource_action"}

# What a pointer refers to for another reason than sending traffic to it.
_NOT_POINTED = _types("""
resource_group virtual_network subnet application_security_group dns_zone private_dns_zone lb
traffic_manager_profile cdn_frontdoor_profile cdn_frontdoor_origin_group user_assigned_identity
""")


class Reach:
    """Follows controls to the resources that they act on, and to their dependents."""

    def __init__(self, plan: Plan) -> None:
        self.kinds = {change.index: change.kind or resource_type(change.address)
                      for change in plan.changes}
        self.dependencies: dict[int, list[int]] = defaultdict(list)
        self.dependents: dict[int, list[int]] = defaultdict(list)
        graph = plan.dependency_graph
        for edge in graph.edges if graph is not None else ():
            self.dependencies[edge.dependent_index].append(edge.dependency_index)
            self.dependents[edge.dependency_index].append(edge.dependent_index)
        self._cache: dict[int, frozenset[int]] = {}
        self._steps = 0

    def _acts(self, source: int, target: int, *tables: dict[str, frozenset[str]]) -> bool:
        return any(self.kinds[target] in table.get(self.kinds[source], ()) for table in tables)

    def _points(self, source: int, target: int) -> bool:
        return self.kinds[source] in POINTERS and self.kinds[target] not in _NOT_POINTED

    def _controls(self, source: int, target: int) -> bool:
        """Whether the source depends on the target to act on it, not to use it."""
        return (self._acts(source, target, PARTS, JOINS, MEMBERS)
                or self._points(source, target))

    def _pointed(self, index: int) -> list[int]:
        return [item for item in self.dependencies[index] if self._points(index, item)]

    def _walk(self, start: int) -> frozenset[int] | None:
        if start in self._cache:
            return self._cache[start]
        seen, pending = {start}, [start]
        pointed: set[int] = set()
        while pending:
            current = pending.pop()
            # Other controls of the same resource depend on it, but this one does not change
            # them. The members of a group do receive its changes.
            following = [item for item in self.dependents[current]
                         if self._acts(item, current, MEMBERS)
                         or not self._controls(item, current)]
            following += [item for item in self.dependencies[current]
                          if self._acts(current, item, JOINS)]
            pointed.update(self._pointed(current))
            self._steps += len(self.dependents[current]) + len(self.dependencies[current])
            if self._steps > MAX_STEPS:
                return None
            for item in following:
                if item not in seen:
                    seen.add(item)
                    pending.append(item)
        self._cache[start] = frozenset(seen | pointed)
        return self._cache[start]

    def of(self, index: int) -> frozenset[int] | None:
        """Everything that the change can act on, or None if the plan is too large."""
        found = {item for item in self.dependencies[index] if self._acts(index, item, MEMBERS)}
        for start in (index, *(item for item in self.dependencies[index]
                               if self._acts(index, item, PARTS))):
            reached = self._walk(start)
            if reached is None:
                return None
            found |= reached
        return frozenset(found - {index})
