# ruff: noqa: E501
"""Resources of the provider azapi, read as their azurerm equivalent.

azapi sends a request to the Azure API, so its type and settings have other names. This module
changes those names in memory, and the rules for azurerm do the rest. What has no equivalent
keeps the general rules.
"""

import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

from andesops.rules.azure import capacity, protection, resource_types, settings
from andesops.rules.azure.arm_types import TYPES
from andesops.rules.evidence import (
    Comparison,
    Resource,
    Setting,
    Signal,
    compare,
    compared_by_kind,
    flat,
    is_unknown,
    kinds,
    strings,
    values,
)

UPDATE, ACTION = "azapi_update_resource", "azapi_resource_action"
_MANAGED = frozenset({"azapi_resource", "azapi_data_plane_resource"})
_KINDS = {arm.lower(): f"azurerm_{name}" for arm, name in (
    line.split() for line in TYPES.strip().splitlines())}
# They hold only settings of another resource, so deleting them does not delete that resource.
_SETTINGS_OF = {arm.lower(): f"azurerm_{name}" for arm, name in (line.split() for line in """
Microsoft.EventHub/namespaces/networkRuleSets eventhub_namespace
Microsoft.ServiceBus/namespaces/networkRuleSets servicebus_namespace
Microsoft.Sql/servers/azureADOnlyAuthentications mssql_server
Microsoft.Sql/servers/databases/backupLongTermRetentionPolicies mssql_database
Microsoft.Sql/servers/databases/backupShortTermRetentionPolicies mssql_database
Microsoft.Sql/servers/databases/transparentDataEncryption mssql_database
Microsoft.Storage/storageAccounts/blobServices storage_account
Microsoft.Storage/storageAccounts/fileServices storage_account
Microsoft.Web/sites/basicPublishingCredentialsPolicies linux_web_app
Microsoft.Web/sites/config linux_web_app
Microsoft.Web/sites/slots/basicPublishingCredentialsPolicies linux_web_app_slot
Microsoft.Web/sites/slots/config linux_web_app_slot
""".strip().splitlines())}

# azurerm setting = Azure property, from `properties` or from the body if it starts with a slash.
# After the colon, how to read the value. If a setting appears twice, the first one found counts.
_COMMON = """
public_network_access_enabled=publicNetworkAccess
public_network_access=publicNetworkAccess
public_network_enabled=publicNetworkAccess
network_rule_set.public_network_access_enabled=publicNetworkAccess
network_rulesets.public_network_access_enabled=publicNetworkAccess
local_auth_enabled=disableLocalAuth:not
local_authentication_enabled=disableLocalAuth:not
minimum_tls_version=minimumTlsVersion
minimum_tls_version=minimalTlsVersion
minimum_tls_version=minimumTlsVersionAllowed
min_tls_version=minimumTlsVersion
min_tls_version=minTlsVersion
minimal_tls_version=minimalTlsVersion
zones=/zones
zone_redundant=zoneRedundant:on
zone_redundant_enabled=zoneRedundant:on
zone_redundancy_enabled=zoneRedundant:on
zone_redundancy_enabled=zoneRedundancy:on
sku=/sku.name
sku.name=/sku.name
sku.capacity=/sku.capacity
sku_name=/sku.name
capacity=/sku.capacity
network_acls.default_action=networkAcls.defaultAction
network_acls.ip_rules=networkAcls.ipRules.value
network_rules.default_action=networkAcls.defaultAction
network_rules.ip_rules=networkAcls.ipRules.value
network_rule_set.default_action=networkRuleSet.defaultAction
network_rule_set.ip_rule.ip_range=networkRuleSet.ipRules.value
network_rule_set.default_action=defaultAction
network_rule_set.ip_rules=ipRules.ipMask
network_rulesets.default_action=defaultAction
network_rulesets.ip_rule.ip_mask=ipRules.ipMask
inbound_ip_rule.ip_mask=inboundIpRules.ipMask
enabled=enabled
enabled=state:on
severity=severity
encryption.key_vault_key_id=encryption.keyVaultProperties.keyIdentifier
"""

_PROPERTIES = """
advanced_threat_protection enabled=isEnabled
api_management sku_name=/sku:name_capacity
app_configuration encryption.key_vault_key_identifier=encryption.keyVaultProperties.keyIdentifier
app_configuration purge_protection_enabled=enablePurgeProtection
app_configuration soft_delete_retention_days=softDeleteRetentionInDays
app_service_environment_v3 remote_debugging_enabled=networkingConfiguration.properties.remoteDebugEnabled
application_gateway autoscale_configuration.max_capacity=autoscaleConfiguration.maxCapacity
application_gateway autoscale_configuration.min_capacity=autoscaleConfiguration.minCapacity
application_gateway firewall_policy_id=firewallPolicy.id
application_gateway sku.capacity=sku.capacity
application_gateway waf_configuration.enabled=webApplicationFirewallConfiguration.enabled
application_gateway waf_configuration.firewall_mode=webApplicationFirewallConfiguration.firewallMode
application_insights internet_ingestion_enabled=publicNetworkAccessForIngestion
application_insights internet_query_enabled=publicNetworkAccessForQuery
application_insights local_authentication_enabled=DisableLocalAuth:not
application_insights retention_in_days=RetentionInDays
application_insights_web_test enabled=Enabled
automation_account encryption.key_vault_key_id=encryption.keyVaultProperties.keyName
automation_variable_int encrypted=isEncrypted
backup_policy_vm instant_restore_retention_days=instantRpRetentionRangeInDays
backup_policy_vm retention_daily.count=retentionPolicy.dailySchedule.retentionDuration.count
backup_policy_vm retention_monthly.count=retentionPolicy.monthlySchedule.retentionDuration.count
backup_policy_vm retention_weekly.count=retentionPolicy.weeklySchedule.retentionDuration.count
backup_policy_vm retention_yearly.count=retentionPolicy.yearlySchedule.retentionDuration.count
backup_protected_vm protection_state=protectionState
bastion_host scale_units=scaleUnits
batch_account network_profile.account_access.default_action=networkProfile.accountAccess.defaultAction
batch_account network_profile.account_access.ip_rule.ip_range=networkProfile.accountAccess.ipRules.value
cdn_endpoint is_http_allowed=isHttpAllowed
cdn_frontdoor_firewall_policy enabled=policySettings.enabledState:on
cdn_frontdoor_firewall_policy mode=policySettings.mode
cdn_frontdoor_route https_redirect_enabled=httpsRedirect:on
cognitive_account customer_managed_key.key_vault_key_id=encryption.keyVaultProperties.keyName
container_app ingress.allow_insecure_connections=configuration.ingress.allowInsecure
container_app template.container.cpu=template.containers.resources.cpu
container_app template.container.memory=template.containers.resources.memory
container_app template.max_replicas=template.scale.maxReplicas
container_app template.min_replicas=template.scale.minReplicas
container_group key_vault_key_id=encryptionProperties.keyName
container_registry admin_enabled=adminUserEnabled
container_registry anonymous_pull_enabled=anonymousPullEnabled
cosmosdb_account automatic_failover_enabled=enableAutomaticFailover
cosmosdb_account backup.retention_in_hours=backupPolicy.periodicModeProperties.backupRetentionIntervalInHours
cosmosdb_account backup.storage_redundancy=backupPolicy.periodicModeProperties.backupStorageRedundancy
cosmosdb_account backup.tier=backupPolicy.continuousModeProperties.tier
cosmosdb_account geo_location.location=locations.locationName
cosmosdb_account ip_range_filter=ipRules.ipAddressOrRange
cosmosdb_account is_virtual_network_filter_enabled=isVirtualNetworkFilterEnabled
cosmosdb_account key_vault_key_id=keyVaultKeyUri
cosmosdb_postgresql_cluster coordinator_storage_quota_in_mb=coordinatorStorageQuotaInMb
cosmosdb_postgresql_cluster coordinator_vcore_count=coordinatorVCores
cosmosdb_postgresql_cluster node_count=nodeCount
cosmosdb_postgresql_cluster node_storage_quota_in_mb=nodeStorageQuotaInMb
cosmosdb_postgresql_cluster node_vcores=nodeVCores
dashboard_grafana api_key_enabled=apiKey:on
data_factory customer_managed_key_id=encryption.keyName
data_protection_backup_vault cross_region_restore_enabled=featureSettings.crossRegionRestoreSettings.state:on
data_protection_backup_vault immutability=securitySettings.immutabilitySettings.state
data_protection_backup_vault redundancy=storageSettings.type
data_protection_backup_vault retention_duration_in_days=securitySettings.softDeleteSettings.retentionDurationInDays
data_protection_backup_vault soft_delete=securitySettings.softDeleteSettings.state
databricks_workspace infrastructure_encryption_enabled=parameters.requireInfrastructureEncryption.value
databricks_workspace managed_disk_cmk_key_vault_key_id=encryption.entities.managedDisk.keyVaultProperties.keyName
databricks_workspace managed_services_cmk_key_vault_key_id=encryption.entities.managedServices.keyVaultProperties.keyName
elastic_san zones=availabilityZones
elastic_san_volume_group encryption.key_vault_key_id=encryptionProperties.keyVaultProperties.keyName
eventgrid_namespace_topic event_retention_in_days=eventRetentionInDays
eventhub message_retention=messageRetentionInDays
eventhub retention_description.retention_time_in_hours=retentionDescription.retentionTimeInHours
eventhub_namespace maximum_throughput_units=maximumThroughputUnits
express_route_circuit bandwidth_in_mbps=serviceProviderProperties.bandwidthInMbps
express_route_gateway scale_units=autoScaleConfiguration.bounds.min
firewall sku_tier=sku.tier
firewall threat_intel_mode=threatIntelMode
firewall_policy insights.enabled=insights.isEnabled
firewall_policy intrusion_detection.mode=intrusionDetection.mode
firewall_policy threat_intelligence_mode=threatIntelMode
fluid_relay_server customer_managed_key.key_vault_key_id=encryption.customerManagedKeyEncryption.keyEncryptionKeyUrl
hdinsight_kafka_cluster disk_encryption.encryption_at_host_enabled=diskEncryptionProperties.encryptionAtHost
hdinsight_kafka_cluster disk_encryption.key_vault_key_id=diskEncryptionProperties.keyName
hdinsight_kafka_cluster encryption_in_transit_enabled=encryptionInTransitProperties.isEncryptionInTransitEnabled
hdinsight_kafka_cluster tls_min_version=minSupportedTlsVersion
healthcare_dicom_service encryption_key_url=encryption.customerManagedKeyEncryption.keyEncryptionKeyUrl
healthcare_service cosmosdb_key_vault_key_versionless_id=cosmosDbConfiguration.keyVaultKeyUri
horizondb_cluster backup_retention_in_days=backup.retentionDays
horizondb_cluster public_network_access=network.publicAccess
iothub network_rule_set.default_action=networkRuleSets.defaultAction
iothub network_rule_set.ip_rule.ip_mask=networkRuleSets.ipRules.ipMask
key_vault purge_protection_enabled=enablePurgeProtection
key_vault soft_delete_retention_days=softDeleteRetentionInDays
key_vault_managed_hardware_security_module purge_protection_enabled=enablePurgeProtection
key_vault_managed_hardware_security_module soft_delete_retention_days=softDeleteRetentionInDays
kubernetes_cluster api_server_access_profile.authorized_ip_ranges=apiServerAccessProfile.authorizedIPRanges
kubernetes_cluster default_node_pool.host_encryption_enabled=agentPoolProfiles.enableEncryptionAtHost:pool
kubernetes_cluster default_node_pool.max_count=agentPoolProfiles.maxCount:pool
kubernetes_cluster default_node_pool.min_count=agentPoolProfiles.minCount:pool
kubernetes_cluster default_node_pool.node_count=agentPoolProfiles.count:pool
kubernetes_cluster default_node_pool.security.secure_boot_enabled=agentPoolProfiles.securityProfile.enableSecureBoot:pool
kubernetes_cluster default_node_pool.security.vtpm_enabled=agentPoolProfiles.securityProfile.enableVTPM:pool
kubernetes_cluster default_node_pool.vm_size=agentPoolProfiles.vmSize:pool
kubernetes_cluster default_node_pool.zones=agentPoolProfiles.availabilityZones:pool
kubernetes_cluster disk_encryption_set_id=diskEncryptionSetID
kubernetes_cluster key_management_service.key_vault_key_id=securityProfile.azureKeyVaultKms.keyId
kubernetes_cluster local_account_disabled=disableLocalAccounts
kubernetes_cluster microsoft_defender.log_analytics_workspace_id=securityProfile.defender.logAnalyticsWorkspaceResourceId
kubernetes_cluster private_cluster_enabled=apiServerAccessProfile.enablePrivateCluster
kubernetes_cluster sku_tier=/sku.tier
kubernetes_cluster_node_pool host_encryption_enabled=enableEncryptionAtHost
kubernetes_cluster_node_pool max_count=maxCount
kubernetes_cluster_node_pool min_count=minCount
kubernetes_cluster_node_pool node_count=count
kubernetes_cluster_node_pool security.secure_boot_enabled=securityProfile.enableSecureBoot
kubernetes_cluster_node_pool security.vtpm_enabled=securityProfile.enableVTPM
kubernetes_cluster_node_pool vm_size=vmSize
kubernetes_cluster_node_pool zones=availabilityZones
kusto_cluster allowed_ip_ranges=allowedIpRangeList
kusto_cluster disk_encryption_enabled=enableDiskEncryption
kusto_cluster double_encryption_enabled=enableDoubleEncryption
kusto_database soft_delete_period=softDeletePeriod
linux_virtual_machine disable_password_authentication=osProfile.linuxConfiguration.disablePasswordAuthentication
linux_virtual_machine encryption_at_host_enabled=securityProfile.encryptionAtHost
linux_virtual_machine os_disk.disk_encryption_set_id=storageProfile.osDisk.managedDisk.diskEncryptionSet.id
linux_virtual_machine os_disk.secure_vm_disk_encryption_set_id=storageProfile.osDisk.managedDisk.securityProfile.diskEncryptionSet.id
linux_virtual_machine os_disk.storage_account_type=storageProfile.osDisk.managedDisk.storageAccountType
linux_virtual_machine secure_boot_enabled=securityProfile.uefiSettings.secureBootEnabled
linux_virtual_machine size=hardwareProfile.vmSize
linux_virtual_machine vtpm_enabled=securityProfile.uefiSettings.vTpmEnabled
linux_virtual_machine_scale_set data_disk.disk_encryption_set_id=virtualMachineProfile.storageProfile.dataDisks.managedDisk.diskEncryptionSet.id
linux_virtual_machine_scale_set disable_password_authentication=virtualMachineProfile.osProfile.linuxConfiguration.disablePasswordAuthentication
linux_virtual_machine_scale_set encryption_at_host_enabled=virtualMachineProfile.securityProfile.encryptionAtHost
linux_virtual_machine_scale_set instances=/sku.capacity
linux_virtual_machine_scale_set os_disk.disk_encryption_set_id=virtualMachineProfile.storageProfile.osDisk.managedDisk.diskEncryptionSet.id
linux_virtual_machine_scale_set os_disk.storage_account_type=virtualMachineProfile.storageProfile.osDisk.managedDisk.storageAccountType
linux_virtual_machine_scale_set secure_boot_enabled=virtualMachineProfile.securityProfile.uefiSettings.secureBootEnabled
linux_virtual_machine_scale_set vtpm_enabled=virtualMachineProfile.securityProfile.uefiSettings.vTpmEnabled
linux_web_app auth_settings_v2.auth_enabled=platform.enabled
linux_web_app end_to_end_tls_encryption_enabled=endToEndEncryptionEnabled
linux_web_app ftp_publish_basic_authentication_enabled=allow
linux_web_app https_only=httpsOnly
linux_web_app site_config.ftps_state=ftpsState
linux_web_app site_config.ftps_state=siteConfig.ftpsState
linux_web_app site_config.ip_restriction_default_action=ipSecurityRestrictionsDefaultAction
linux_web_app site_config.ip_restriction_default_action=siteConfig.ipSecurityRestrictionsDefaultAction
linux_web_app site_config.minimum_tls_version=minTlsVersion
linux_web_app site_config.minimum_tls_version=siteConfig.minTlsVersion
linux_web_app site_config.remote_debugging_enabled=remoteDebuggingEnabled
linux_web_app site_config.remote_debugging_enabled=siteConfig.remoteDebuggingEnabled
linux_web_app site_config.scm_minimum_tls_version=scmMinTlsVersion
linux_web_app site_config.scm_minimum_tls_version=siteConfig.scmMinTlsVersion
linux_web_app site_config.worker_count=numberOfWorkers
linux_web_app site_config.worker_count=siteConfig.numberOfWorkers
linux_web_app webdeploy_publish_basic_authentication_enabled=allow
log_analytics_data_export_rule enabled=enable
log_analytics_workspace cmk_for_query_forced=forceCmkForQuery
log_analytics_workspace daily_quota_gb=workspaceCapping.dailyQuotaGb
log_analytics_workspace internet_ingestion_access_type=publicNetworkAccessForIngestion
log_analytics_workspace internet_query_access_type=publicNetworkAccessForQuery
log_analytics_workspace local_authentication_enabled=features.disableLocalAuth:not
log_analytics_workspace retention_in_days=retentionInDays
log_analytics_workspace_table_custom_log retention_in_days=retentionInDays
log_analytics_workspace_table_custom_log total_retention_in_days=totalRetentionInDays
managed_disk disk_encryption_set_id=encryption.diskEncryptionSetId
managed_disk disk_iops_read_write=diskIOPSReadWrite
managed_disk disk_mbps_read_write=diskMBpsReadWrite
managed_disk disk_size_gb=diskSizeGB
managed_disk secure_vm_disk_encryption_set_id=securityProfile.secureVMDiskEncryptionSetId
managed_disk storage_account_type=/sku.name
managed_lustre_file_system encryption_key.key_url=encryptionSettings.keyEncryptionKey.keyUrl
managed_redis customer_managed_key.key_vault_key_id=encryption.customerManagedKeyEncryption.keyEncryptionKeyUrl
managed_redis default_database.access_keys_authentication_enabled=accessKeysAuthentication:on
managed_redis default_database.client_protocol=clientProtocol
managed_redis high_availability_enabled=highAvailability:on
mongo_cluster compute_tier=compute.tier
mongo_cluster customer_managed_key.key_vault_key_id=encryption.customerManagedKeyEncryption.keyEncryptionKeyUrl
mongo_cluster high_availability_mode=highAvailability.targetMode
mongo_cluster storage_size_in_gb=storage.sizeGb
monitor_autoscale_setting profile.capacity.maximum=profiles.capacity.maximum:number
monitor_autoscale_setting profile.capacity.minimum=profiles.capacity.minimum:number
monitor_data_collection_endpoint public_network_access_enabled=networkAcls.publicNetworkAccess
monitor_diagnostic_setting enabled_log.category=logs.category:logs
monitor_diagnostic_setting enabled_log.category_group=logs.categoryGroup:logs
mssql_database long_term_retention_policy.monthly_retention=monthlyRetention
mssql_database long_term_retention_policy.weekly_retention=weeklyRetention
mssql_database long_term_retention_policy.yearly_retention=yearlyRetention
mssql_database max_size_gb=maxSizeBytes
mssql_database read_replica_count=highAvailabilityReplicaCount
mssql_database short_term_retention_policy.retention_days=retentionDays
mssql_database sku_name=/sku:database
mssql_database storage_account_type=requestedBackupStorageRedundancy
mssql_database transparent_data_encryption_enabled=state:on
mssql_database transparent_data_encryption_key_vault_key_id=encryptionProtector
mssql_database_extended_auditing_policy retention_in_days=retentionDays
mssql_elasticpool high_availability_replica_count=highAvailabilityReplicaCount
mssql_elasticpool max_size_gb=maxSizeBytes
mssql_elasticpool sku.tier=/sku.tier
mssql_managed_instance azure_active_directory_administrator.azuread_authentication_only_enabled=administrators.azureADOnlyAuthentication
mssql_managed_instance public_data_endpoint_enabled=publicDataEndpointEnabled
mssql_managed_instance storage_account_type=requestedBackupStorageRedundancy
mssql_managed_instance storage_iops=storageIOps
mssql_managed_instance storage_size_in_gb=storageSizeInGB
mssql_managed_instance vcores=vCores
mssql_managed_instance_security_alert_policy retention_days=retentionDays
mssql_managed_instance_transparent_data_encryption key_vault_key_id=serverKeyName:own_key
mssql_server azuread_administrator.azuread_authentication_only=administrators.azureADOnlyAuthentication
mssql_server azuread_administrator.azuread_authentication_only=azureADOnlyAuthentication
mssql_server transparent_data_encryption_key_vault_key_id=keyId
mssql_server_extended_auditing_policy retention_in_days=retentionDays
mssql_server_security_alert_policy retention_days=retentionDays
mssql_server_security_alert_policy state=state
mssql_server_transparent_data_encryption key_vault_key_id=serverKeyName:own_key
mysql_flexible_server backup_retention_days=backup.backupRetentionDays
mysql_flexible_server customer_managed_key.geo_backup_key_vault_key_id=dataEncryption.geoBackupKeyURI
mysql_flexible_server customer_managed_key.key_vault_key_id=dataEncryption.primaryKeyURI
mysql_flexible_server geo_redundant_backup_enabled=backup.geoRedundantBackup:on
mysql_flexible_server high_availability.mode=highAvailability.mode:not_disabled
mysql_flexible_server public_network_access=network.publicNetworkAccess
mysql_flexible_server sku_name=/sku:server
mysql_flexible_server storage.iops=storage.iops
mysql_flexible_server storage.size_gb=storage.storageSizeGB
netapp_pool size_in_tb=size
netapp_volume encryption_key_source=encryptionKeySource
netapp_volume smb3_protocol_encryption_enabled=smbEncryption
netapp_volume storage_quota_in_gb=usageThreshold
network_watcher_flow_log retention_policy.days=retentionPolicy.days
nginx_deployment capacity=scalingProperties.capacity
postgresql_flexible_server authentication.password_auth_enabled=authConfig.passwordAuth:on
postgresql_flexible_server backup_retention_days=backup.backupRetentionDays
postgresql_flexible_server customer_managed_key.geo_backup_key_vault_key_id=dataEncryption.geoBackupKeyURI
postgresql_flexible_server customer_managed_key.key_vault_key_id=dataEncryption.primaryKeyURI
postgresql_flexible_server geo_redundant_backup_enabled=backup.geoRedundantBackup:on
postgresql_flexible_server high_availability.mode=highAvailability.mode:not_disabled
postgresql_flexible_server public_network_access_enabled=network.publicNetworkAccess
postgresql_flexible_server sku_name=/sku:server
postgresql_flexible_server storage_iops=storage.iops
postgresql_flexible_server storage_mb=storage.storageSizeGB
postgresql_flexible_server storage_throughput=storage.throughput
postgresql_flexible_server storage_tier=storage.tier
public_ip ddos_protection_mode=ddosSettings.protectionMode
recovery_services_vault cross_region_restore_enabled=redundancySettings.crossRegionRestore:on
recovery_services_vault encryption.infrastructure_encryption_enabled=encryption.infrastructureEncryption:on
recovery_services_vault immutability=securitySettings.immutabilitySettings.state
recovery_services_vault storage_mode_type=redundancySettings.standardTierStorageRedundancy
redhat_openshift_cluster main_profile.disk_encryption_set_id=masterProfile.diskEncryptionSetId
redhat_openshift_cluster worker_profile.disk_encryption_set_id=workerProfiles.diskEncryptionSetId
redis_cache access_keys_authentication_enabled=disableAccessKeyAuthentication:not
redis_cache capacity=sku.capacity
redis_cache family=sku.family
redis_cache non_ssl_port_enabled=enableNonSslPort
redis_cache redis_configuration.aof_backup_enabled=redisConfiguration.aof-backup-enabled:on
redis_cache redis_configuration.rdb_backup_enabled=redisConfiguration.rdb-backup-enabled:on
redis_cache shard_count=shardCount
redis_cache sku_name=sku.name
role_assignment role_definition_id=roleDefinitionId
role_definition permissions.actions=permissions.actions
search_service allowed_ips=networkRuleSet.ipRules.value
search_service customer_managed_key_enforcement_enabled=encryptionWithCmk.enforcement:on
search_service partition_count=partitionCount
search_service replica_count=replicaCount
security_center_subscription_pricing tier=pricingTier
service_plan maximum_elastic_worker_count=maximumElasticWorkerCount
service_plan worker_count=/sku.capacity
service_plan zone_balancing_enabled=zoneRedundant
servicebus_namespace customer_managed_key.key_vault_key_id=encryption.keyVaultProperties.keyName
spring_cloud_api_portal https_only_enabled=httpsOnly
spring_cloud_api_portal public_network_access_enabled=public
spring_cloud_app https_only=httpsOnly
spring_cloud_dev_tool_portal public_network_access_enabled=public
spring_cloud_gateway https_only=httpsOnly
spring_cloud_gateway public_network_access_enabled=public
storage_account account_replication_type=/sku.name:replication
storage_account allow_nested_items_to_be_public=allowBlobPublicAccess
storage_account blob_properties.container_delete_retention_policy.days=containerDeleteRetentionPolicy.days
storage_account blob_properties.delete_retention_policy.days=deleteRetentionPolicy.days
storage_account blob_properties.restore_policy.days=restorePolicy.days
storage_account blob_properties.versioning_enabled=isVersioningEnabled
storage_account customer_managed_key.key_vault_key_id=encryption.keyvaultproperties.keyname
storage_account https_traffic_only_enabled=supportsHttpsTrafficOnly
storage_account immutability_policy.state=immutableStorageWithVersioning.immutabilityPolicy.state
storage_account infrastructure_encryption_enabled=encryption.requireInfrastructureEncryption
storage_account local_user_enabled=isLocalUserEnabled
storage_account share_properties.retention_policy.days=shareDeleteRetentionPolicy.days
storage_account shared_access_key_enabled=allowSharedKeyAccess
storage_container container_access_type=publicAccess
storage_container_immutability_policy immutability_period_in_days=immutabilityPeriodSinceCreationInDays
storage_encryption_scope infrastructure_encryption_required=requireInfrastructureEncryption
storage_encryption_scope key_vault_key_id=keyVaultProperties.keyUri
storage_share quota=shareQuota
stream_analytics_cluster streaming_capacity=/sku.capacity
stream_analytics_job streaming_units=transformation.properties.streamingUnits
subnet address_prefixes=addressPrefix
subnet address_prefixes=addressPrefixes
synapse_sql_pool storage_account_type=storageAccountType
synapse_sql_pool_extended_auditing_policy retention_in_days=retentionDays
synapse_sql_pool_security_alert_policy policy_state=state
synapse_sql_pool_security_alert_policy retention_days=retentionDays
synapse_workspace azuread_authentication_only=azureADOnlyAuthentication
synapse_workspace customer_managed_key.key_versionless_id=encryption.cmk.key.keyVaultUrl
synapse_workspace data_exfiltration_protection_enabled=managedVirtualNetworkSettings.preventDataExfiltration
synapse_workspace_extended_auditing_policy retention_in_days=retentionDays
synapse_workspace_security_alert_policy policy_state=state
synapse_workspace_security_alert_policy retention_days=retentionDays
virtual_hub virtual_router_auto_scale_min_capacity=virtualRouterAutoScaleConfiguration.minCapacity
virtual_network address_space=addressSpace.addressPrefixes
virtual_network ddos_protection_plan.enable=enableDdosProtection
virtual_network subnet.name=subnets.name
virtual_network_gateway sku=sku.name
virtual_wan disable_vpn_encryption=disableVpnEncryption
vpn_gateway scale_unit=vpnGatewayScaleUnit
web_application_firewall_policy policy_settings.enabled=policySettings.state:on
web_application_firewall_policy policy_settings.mode=policySettings.mode
web_pubsub_hub anonymous_connections_enabled=anonymousConnectPolicy:allow
"""
# Resources whose properties are named like in azurerm, but in the style of the Azure API.
_SAME_NAMES = ("network_security_rule", "mssql_firewall_rule", "mysql_flexible_server_firewall_rule",
               "postgresql_flexible_server_firewall_rule", "synapse_firewall_rule",
               "cosmosdb_postgresql_firewall_rule", "mongo_cluster_firewall_rule",
               "horizondb_firewall_rule", "redis_firewall_rule")


@dataclass(frozen=True, slots=True)
class _Property:
    path: str
    arm: str
    read: str


def _property(text: str) -> _Property:
    path, _, rest = text.partition("=")
    arm, _, read = rest.partition(":")
    return _Property(path, arm.removeprefix("/") if arm.startswith("/") else f"properties.{arm}",
                     read)


COMMON = tuple(_property(line) for line in _COMMON.split())
PROPERTIES: dict[str, tuple[_Property, ...]] = {}
for _line in _PROPERTIES.strip().splitlines():
    _kind, _text = _line.split()
    PROPERTIES[f"azurerm_{_kind}"] = (
        *PROPERTIES.get(f"azurerm_{_kind}", ()), _property(_text))
PROPERTIES["azurerm_linux_web_app_slot"] = PROPERTIES["azurerm_linux_web_app"]
_COSMOS = kinds("cosmosdb_cassandra_keyspace cosmosdb_cassandra_table cosmosdb_gremlin_database "
                "cosmosdb_gremlin_graph cosmosdb_mongo_collection cosmosdb_mongo_database "
                "cosmosdb_sql_container cosmosdb_sql_database cosmosdb_table")
for _kind in _COSMOS:
    PROPERTIES[_kind] = tuple(map(_property, (
        "throughput=options.throughput",
        "autoscale_settings.max_throughput=options.autoscaleSettings.maxThroughput")))


# What the rules read of each type, and whether they ignore a value that is no longer set.
_USED: dict[str, dict[str, bool]] = {}
_RULES: tuple[Setting | Comparison, ...] = (
    *settings.SETTINGS, *protection.SETTINGS, *protection.COMPARISONS, *capacity.COMPARISONS)
for _item in _RULES:
    for _kind in _item.kinds:
        _paths = _USED.setdefault(_kind, {"severity": True})
        _paths[_item.path] = isinstance(_item, Comparison) and _item.unset == "ignore"
        if isinstance(_item, Comparison) and _item.same:
            _paths.setdefault(_item.same, True)
for _table in (resource_types.DEFAULT_ACTIONS, resource_types.ALLOWED_ADDRESSES):
    for _kind, _path in _table.items():
        _USED.setdefault(_kind, {})[_path] = False


def _on(value: object) -> object:
    if isinstance(value, str):
        return value.lower() in ("enabled", "true", "on")
    return value


def _not(value: object) -> object:
    return not value if isinstance(value, bool) else value


def _number(value: object) -> object:
    return int(value) if isinstance(value, str) and re.fullmatch("[0-9]{1,9}", value) else value


def _joined(value: object) -> object:
    if not isinstance(value, dict):
        return None
    return f"{value.get('name')}_{value.get('capacity')}"


def _database_size(value: object) -> object:
    """The API accepts GP_Gen5 with a capacity, or GP_Gen5_2 alone."""
    name = value.get("name") if isinstance(value, dict) else None
    if isinstance(name, str) and re.fullmatch(r"(?i)(gp|bc|hs)(_s)?_[a-z]+[0-9]*", name):
        return _joined(value)
    return name


def _server_size(value: object) -> object:
    if not isinstance(value, dict):
        return None
    tier = {"burstable": "B", "generalpurpose": "GP", "memoryoptimized": "MO",
            "businesscritical": "MO"}.get(str(value.get("tier")).lower())
    return f"{tier}_{value.get('name')}"


_READERS: dict[str, Callable[[object], object]] = {
    "": lambda value: value,
    "on": _on, "not": _not, "number": _number, "name_capacity": _joined,
    "database": _database_size, "server": _server_size,
    "allow": lambda value: value.lower() == "allow" if isinstance(value, str) else value,
    "not_disabled": lambda value: "" if str(value).lower() == "disabled" else value,
    # The key that Azure manages has this fixed name.
    "own_key": lambda value: "" if str(value).lower() == "servicemanaged" else value,
    "replication": lambda value: value.rpartition("_")[2] if isinstance(value, str) else value,
}


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", name).lower()


def _renamed(value: object) -> object:
    if isinstance(value, dict):
        return {_snake(str(name)): _renamed(item) for name, item in value.items()}
    return [_renamed(item) for item in value] if isinstance(value, list) else value


def _put(target: dict[str, Any], path: str, found: list[object]) -> None:
    """Store the values as azurerm does: nested blocks are lists of objects."""
    *blocks, name = path.split(".")
    if not blocks:
        target[name] = found[0] if len(found) == 1 else found
        return
    for block in blocks[:-1]:
        inner = target.setdefault(block, [{}])
        target = inner[0]
    target.setdefault(blocks[-1], [{}]).extend({name: value} for value in found)


def _body(value: object) -> object:
    """The request; the first versions of the provider wrote it as text."""
    body = value.get("body") if isinstance(value, dict) else None
    if isinstance(body, str):
        try:
            return json.loads(body)
        except (ValueError, RecursionError):
            return None
    return body


def _blocks(value: object, path: str) -> list[Any]:
    """Child resources declared inside another one, with their name next to their properties."""
    return [{"name": item.get("name")} | item["properties"] for item in flat(values(value, path))
            if isinstance(item, dict) and isinstance(item.get("properties"), dict)]


def _firewall_rules(collections: list[Any]) -> dict[str, Any]:
    """Azure Firewall separates its rules by type; azurerm has one block for each."""
    names = {"natrule": "nat_rule_collection", "networkrule": "network_rule_collection",
             "applicationrule": "application_rule_collection"}
    result: dict[str, Any] = {}
    for collection in collections:
        if not isinstance(collection, dict):
            continue
        for rule in flat(values(collection, "rules")):
            if not isinstance(rule, dict):
                continue
            block = names.get(str(rule.get("ruleType")).lower())
            if block is None:
                continue
            fields: Any = _renamed(rule)
            fields["destination_urls"] = fields.get("target_urls")
            fields["protocols"] = [item for name in ("ip_protocols", "protocols")
                                   for item in flat(values(fields, name))]
            result.setdefault(block, []).append(
                {"action": next(iter(strings(collection, "action.type")), ""), "rule": [fields]})
    return result


def _special(kind: str, body: Any) -> dict[str, Any]:
    """Lists whose elements must stay together to be understood."""
    name = kind.removeprefix("azurerm_")
    if name in _SAME_NAMES:
        fields: Any = _renamed(next(iter(values(body, "properties")), None))
        return fields if isinstance(fields, dict) else {}
    if name == "network_security_group":
        rules = _blocks(body, "properties.securityRules")
        return {"security_rule": _renamed(rules)} if rules else {}
    if name == "firewall_policy_rule_collection_group":
        return _firewall_rules(list(flat(values(body, "properties.ruleCollections"))))
    if name == "virtual_network":
        # Which subnets have a network security group, and which have a route table.
        subnets = _blocks(body, "properties.subnets")
        return {field: [subnet["name"] for subnet in subnets if strings(subnet, f"{arm}.id")]
                for field, arm in (("_groups", "networkSecurityGroup"), ("_routes", "routeTable"))}
    if name == "subnet":
        return {field: strings(body, f"properties.{arm}.id")
                for field, arm in (("_groups", "networkSecurityGroup"), ("_routes", "routeTable"))}
    return {}


def _pool(body: object, name: object) -> object:
    """Keep one group of nodes of a cluster, to compare it with itself."""
    pools = [item for item in flat(values(body, "properties.agentPoolProfiles"))
             if isinstance(item, dict) and item.get("name") == name]
    return {"properties": {"agentPoolProfiles": pools[:1]}}


def _read(item: _Property, body: object, pool: object) -> list[object]:
    if item.read == "pool":
        found = values(_pool(body, pool), item.arm)
    elif item.read == "logs":
        parent, _, name = item.arm.rpartition(".")
        found = [log[name] for log in flat(values(body, parent))
                 if isinstance(log, dict) and log.get("enabled") is not False and name in log]
    else:
        found = [_READERS[item.read](value) for value in values(body, item.arm)]
    return [value for value in found if value is not None]


def _identity(value: dict[str, Any], body: object) -> Any:
    if value.get("identity"):
        return value["identity"]
    found = next(iter(values(body, "identity")), None)
    if not isinstance(found, dict):
        return []
    owned = found.get("userAssignedIdentities")
    return [{"type": found.get("type"),
             "identity_ids": list(owned) if isinstance(owned, dict) else []}]


def _translated(kind: str, change: dict[str, Any], partial: bool) -> dict[str, Any]:
    """The change with the names of azurerm. If `partial`, what is not written stays the same."""
    before, after = change.get("before"), change.get("after")
    mask = change.get("after_unknown")
    mask = mask if isinstance(mask, dict) else {}
    old, new, hidden = _body(before), _body(after), mask.get("body")
    if hidden is None and isinstance(after, dict) and after.get("body") and new is None:
        hidden = True
    result: dict[str, Any] = {"before": None, "after": {}, "after_unknown": {}}
    pool = next((item.get("name") for item in flat(values(old, "properties.agentPoolProfiles"))
                 if isinstance(item, dict)), None)
    seen: set[str] = set()
    previous: dict[str, Any] = {}
    used = _USED.get(kind, {})
    for item in (*PROPERTIES.get(kind, ()), *(item for item in COMMON if item.path in used)):
        if item.path in seen:
            continue
        was, now = _read(item, old, pool), _read(item, new, pool)
        unknown = is_unknown(hidden, item.arm)
        if not (was or now or unknown):
            continue
        seen.add(item.path)
        if was:
            _put(previous, item.path, was)
        if now:
            _put(result["after"], item.path, now)
        elif was and partial and not unknown:
            _put(result["after"], item.path, was)
        if unknown or (was and not now and not partial and not used.get(item.path, True)):
            # What Azure does with a property that is no longer sent depends on the service.
            result["after_unknown"] = _unknown(result["after_unknown"], item.path)
    previous |= _special(kind, old)
    special = _special(kind, new)
    result["after"] |= special if special or not partial else _special(kind, old)
    result["after_unknown"] |= _hidden_rules(kind, hidden)
    if isinstance(before, dict):
        result["before"] = previous | {"identity": _identity(before, old)}
    if isinstance(after, dict):
        result["after"]["identity"] = _identity(after, new)
    if "identity" in mask or is_unknown(hidden, "identity"):
        result["after_unknown"]["identity"] = mask.get("identity") or is_unknown(
            hidden, "identity")
    return result


def _hidden_rules(kind: str, hidden: object) -> dict[str, Any]:
    """Which parts of the rules of a firewall are not known yet."""
    name, every = kind.removeprefix("azurerm_"), {"source_address_prefix": True,
                                                  "source_addresses": True}
    if name in _SAME_NAMES:
        if hidden is True or True in values(hidden, "properties"):
            return every | {"start_ip_address": True}
        return _special(kind, hidden)
    if name == "network_security_group":
        rules = _renamed(_blocks(hidden, "properties.securityRules"))
        whole = _is_whole(hidden, "properties.securityRules")
        return {"security_rule": [every]} if whole else {"security_rule": rules} if rules else {}
    if name == "firewall_policy_rule_collection_group":
        found = _renamed(list(flat(values(hidden, "properties.ruleCollections.rules"))))
        whole = _is_whole(hidden, "properties.ruleCollections.rules")
        return {f"{block}_rule_collection": [{"rule": [every] if whole else found}]
                for block in ("nat", "network", "application")} if whole or found else {}
    return {}


def _is_whole(mask: object, path: str) -> bool:
    """Whether everything at the path is unknown, and not only one of its parts."""
    names = path.split(".")
    return mask is True or any(
        True in flat(values(mask, ".".join(names[:end]))) for end in range(1, len(names) + 1))


def _unknown(mask: dict[str, Any], path: str) -> dict[str, Any]:
    first, _, rest = path.partition(".")
    inner = mask.get(first)
    if not rest or inner is True:
        return mask | {first: True}
    return mask | {first: _unknown(inner if isinstance(inner, dict) else {}, rest)}


# A subnet loses them when its request no longer has them.
_DETACHED = compared_by_kind(
    Comparison("AO-AZURE-002", "high", reason, path, kinds("subnet virtual_network"),
               lambda before, after: len(list(flat(after))) < len(list(flat(before))), "lost")
    for path, reason in (
        ("_groups", "A subnet is left without its network security group."),
        ("_routes", "A subnet is left without its route table.")))


@dataclass(frozen=True, slots=True)
class Reading:
    """What a resource is for the rules: its role, and its settings with their usual names."""

    kind: str
    settings_of: str
    change: dict[str, Any]
    signals: tuple[Signal, ...] = ()


def _arm_type(change: dict[str, Any]) -> str:
    for value in (change.get("after"), change.get("before")):
        text = value.get("type") if isinstance(value, dict) else None
        if isinstance(text, str):
            return text.partition("@")[0].lower()
    return ""


def _acts(kind: str, change: dict[str, Any], operation: str) -> Iterator[Signal]:
    """Both change something that already exists, and the plan does not say how it is now."""
    creates = operation != "delete" and operation != "forget"
    if kind == UPDATE:
        if operation == "create" or operation.startswith("replace"):
            yield Signal("medium", "AO-AZURE-122",
                         "Changes settings of something that already exists; "
                         "the plan does not show their current values.")
        return
    value = change.get("after") if creates else change.get("before")
    value = value if isinstance(value, dict) else {}
    at_the_end = str(value.get("when")).lower() == "destroy"
    if at_the_end == creates and not operation.startswith("replace"):
        return
    method = str(value.get("method") or "POST").upper()
    if method == "DELETE":
        yield Signal("high", "AO-AZURE-122",
                     "Asks Azure to delete something, outside the control of Terraform.")
    elif method not in ("GET", "HEAD"):
        yield Signal("medium", "AO-AZURE-122",
                     "Runs an action on something that already exists.")


def read(kind: str, change: dict[str, Any], operation: str) -> Reading:
    """The equivalent of any resource of azapi; the resources of other providers do not change."""
    if kind in (UPDATE, ACTION):
        signals = tuple(_acts(kind, change, operation))
        arm = _arm_type(change)
        settings_of = _KINDS.get(arm) or _SETTINGS_OF.get(arm, kind)
        if kind == ACTION or settings_of == kind:
            return Reading(kind, kind, change, signals)
        translated = _translated(settings_of, change, True)
        return Reading(kind, settings_of, translated,
                       (*signals, *_detached(settings_of, translated)))
    if kind not in _MANAGED:
        return Reading(kind, kind, change)
    arm = _arm_type(change)
    role = _KINDS.get(arm, kind)
    settings_of = _SETTINGS_OF.get(arm, role)
    if settings_of == kind:
        return Reading(kind, kind, change)
    translated = _translated(settings_of, change, False)
    return Reading(role, settings_of, translated, tuple(_detached(settings_of, translated)))


def _detached(kind: str, change: dict[str, Any]) -> Iterator[Signal]:
    before = change["before"]
    if before and change["after"]:
        yield from compare(Resource(kind, before, change["after"], change["after_unknown"], False),
                           _DETACHED)
