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

# Types with these settings for access from public networks.
PUBLIC_ACCESS_FLAG = frozenset(f"azurerm_{name}" for name in """
api_management arc_private_link_scope automation_account batch_account bot_channels_registration
bot_service_azure_bot cognitive_account container_registry cosmosdb_account dashboard_grafana
databricks_workspace eventgrid_domain eventgrid_topic eventhub_namespace
function_app_flex_consumption healthcare_dicom_service healthcare_service iotcentral_application
iothub iothub_device_update_account iothub_dps key_vault
key_vault_managed_hardware_security_module kusto_cluster linux_function_app
linux_function_app_slot linux_web_app linux_web_app_slot machine_learning_workspace managed_disk
monitor_data_collection_endpoint monitor_workspace mssql_server postgresql_flexible_server
recovery_services_vault redis_cache resource_management_private_link_association search_service
servicebus_namespace signalr_service snapshot spring_cloud_api_portal
spring_cloud_dev_tool_portal spring_cloud_gateway static_web_app storage_account
synapse_workspace virtual_desktop_workspace web_pubsub windows_function_app
windows_function_app_slot windows_web_app windows_web_app_slot
""".split())
PUBLIC_ACCESS_MODE = frozenset(f"azurerm_{name}" for name in """
ai_foundry app_configuration container_app_environment eventgrid_namespace
eventgrid_partner_namespace horizondb_cluster logic_app_standard machine_learning_registry
managed_redis mongo_cluster mysql_flexible_server storage_account video_indexer_account
virtual_desktop_host_pool web_pubsub_socketio
""".split())

# Where a built-in firewall says what happens to addresses without a rule: Allow or Deny.
DEFAULT_ACTIONS = {
    "azurerm_batch_account": "network_profile.account_access.default_action",
    "azurerm_cognitive_account": "network_acls.default_action",
    "azurerm_container_registry": "network_rule_set.default_action",
    "azurerm_eventhub_namespace": "network_rulesets.default_action",
    "azurerm_iotcentral_application_network_rule_set": "default_action",
    "azurerm_iothub": "network_rule_set.default_action",
    "azurerm_key_vault": "network_acls.default_action",
    "azurerm_key_vault_managed_hardware_security_module": "network_acls.default_action",
    "azurerm_servicebus_namespace": "network_rule_set.default_action",
    "azurerm_signalr_service_network_acl": "default_action",
    "azurerm_storage_account": "network_rules.default_action",
    "azurerm_storage_account_network_rules": "default_action",
    "azurerm_web_pubsub_network_acl": "default_action",
    **{f"azurerm_{name}": "site_config.ip_restriction_default_action" for name in """
function_app_flex_consumption linux_function_app linux_function_app_slot linux_web_app
linux_web_app_slot logic_app_standard windows_function_app windows_function_app_slot
windows_web_app windows_web_app_slot
""".split()},
}

# Where it lists the allowed addresses. App Service is left out: its rules can also deny.
ALLOWED_ADDRESSES = {
    "azurerm_batch_account": "network_profile.account_access.ip_rule.ip_range",
    "azurerm_cognitive_account": "network_acls.ip_rules",
    "azurerm_container_registry": "network_rule_set.ip_rule.ip_range",
    "azurerm_cosmosdb_account": "ip_range_filter",
    "azurerm_eventgrid_domain": "inbound_ip_rule.ip_mask",
    "azurerm_eventgrid_namespace": "inbound_ip_rule.ip_mask",
    "azurerm_eventgrid_partner_namespace": "inbound_ip_rule.ip_mask",
    "azurerm_eventgrid_topic": "inbound_ip_rule.ip_mask",
    "azurerm_eventhub_namespace": "network_rulesets.ip_rule.ip_mask",
    "azurerm_iotcentral_application_network_rule_set": "ip_rule.ip_mask",
    "azurerm_iothub": "network_rule_set.ip_rule.ip_mask",
    "azurerm_key_vault": "network_acls.ip_rules",
    "azurerm_kubernetes_automatic_cluster": "api_server_access.authorized_ip_ranges",
    "azurerm_kubernetes_cluster": "api_server_access_profile.authorized_ip_ranges",
    "azurerm_kusto_cluster": "allowed_ip_ranges",
    "azurerm_search_service": "allowed_ips",
    "azurerm_servicebus_namespace": "network_rule_set.ip_rules",
    "azurerm_storage_account": "network_rules.ip_rules",
    "azurerm_storage_account_network_rules": "ip_rules",
}

# Without a default action, an empty list lets every address connect.
EMPTY_ALLOWS_ALL = frozenset(f"azurerm_{name}" for name in """
cosmosdb_account eventgrid_domain eventgrid_namespace eventgrid_partner_namespace eventgrid_topic
kubernetes_automatic_cluster kubernetes_cluster kusto_cluster search_service
""".split())

# Rules with a first and a last address.
ADDRESS_RANGE_RULES = frozenset(f"azurerm_{name}" for name in """
cosmosdb_postgresql_firewall_rule horizondb_firewall_rule mongo_cluster_firewall_rule
mssql_firewall_rule mysql_flexible_server_firewall_rule
postgresql_flexible_server_firewall_rule redis_firewall_rule synapse_firewall_rule
""".split())

# Here the range from 0.0.0.0 to 0.0.0.0 means every service inside Azure.
ZERO_ALLOWS_AZURE = frozenset(f"azurerm_{name}" for name in """
cosmosdb_postgresql_firewall_rule mssql_firewall_rule mysql_flexible_server_firewall_rule
postgresql_flexible_server_firewall_rule synapse_firewall_rule
""".split())
