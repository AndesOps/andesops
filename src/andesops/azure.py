"""Azure resource types whose changes deserve attention beyond their dependencies.

The lists are curated and incomplete on purpose: a type belongs here only when its role
is clear from its name and documentation. Types are checked against the azurerm schema
when they are added; an unknown type simply uses the general rules.
"""

# Deleting or replacing the resource can delete what users stored in it.
PERSISTENT_DATA = frozenset(f"azurerm_{name}" for name in """
app_configuration container_registry cosmosdb_account cosmosdb_cassandra_keyspace
cosmosdb_cassandra_table cosmosdb_gremlin_database cosmosdb_gremlin_graph
cosmosdb_mongo_collection cosmosdb_mongo_database cosmosdb_postgresql_cluster
cosmosdb_sql_container cosmosdb_sql_database cosmosdb_table data_protection_backup_vault
eventhub key_vault key_vault_certificate key_vault_key key_vault_managed_hardware_security_module
key_vault_managed_hardware_security_module_key key_vault_secret kusto_cluster kusto_database
linux_virtual_machine log_analytics_workspace managed_disk managed_redis mssql_database
mssql_managed_database mssql_managed_instance mssql_server mysql_flexible_database
mysql_flexible_server netapp_volume postgresql_flexible_server postgresql_flexible_server_database
recovery_services_vault redis_cache search_service servicebus_namespace servicebus_queue
servicebus_subscription servicebus_topic storage_account storage_blob storage_container
storage_data_lake_gen2_filesystem storage_queue storage_share storage_table synapse_sql_pool
windows_virtual_machine
""".split())

# Small resources that act on another one: they filter, route or resolve its traffic.
TRAFFIC_CONTROL = frozenset(f"azurerm_{name}" for name in """
cosmosdb_postgresql_firewall_rule dns_a_record dns_aaaa_record dns_cname_record dns_mx_record
dns_ns_record firewall_application_rule_collection firewall_nat_rule_collection
firewall_network_rule_collection firewall_policy_rule_collection_group mssql_firewall_rule
mssql_virtual_network_rule mysql_flexible_server_firewall_rule nat_gateway_public_ip_association
network_interface_security_group_association network_security_rule
postgresql_flexible_server_firewall_rule private_dns_a_record private_dns_aaaa_record
private_dns_cname_record private_dns_zone_virtual_network_link redis_firewall_rule route
storage_account_network_rules subnet_nat_gateway_association
subnet_network_security_group_association subnet_route_table_association
virtual_network_dns_servers virtual_network_peering
""".split())

# Their own settings hold rules, so an update can change traffic without any dependency.
TRAFFIC_SETTINGS = TRAFFIC_CONTROL | frozenset(f"azurerm_{name}" for name in """
application_gateway cdn_frontdoor_firewall_policy firewall firewall_policy
network_security_group route_table virtual_network_gateway_connection
web_application_firewall_policy
""".split())

ACCESS = frozenset(f"azurerm_{name}" for name in """
cosmosdb_mongo_role_definition cosmosdb_sql_role_assignment cosmosdb_sql_role_definition
federated_identity_credential key_vault_access_policy
key_vault_managed_hardware_security_module_role_assignment pim_active_role_assignment
pim_eligible_role_assignment redis_cache_access_policy_assignment role_assignment
role_definition synapse_role_assignment
""".split())

DELETION_LOCK = "azurerm_management_lock"

# Containers of everything else: depending on one says nothing about the target of a rule.
RESOURCE_GROUP = "azurerm_resource_group"
