"""Azure settings that keep data, copies, logs and protections.

They complement `settings`: most of them are quantities or levels, such as the days that a
backup is kept, so they are compared with their previous value instead of being weak or not.
"""

import re
from collections.abc import Iterator

from andesops.rules.evidence import (
    Comparison,
    Resource,
    Setting,
    Signal,
    by_kind,
    compare,
    compared_by_kind,
    is_false,
    is_true,
    is_unknown,
    kinds,
    less,
    level,
    number,
    one_of,
    strings,
    unclear,
    values,
    weak_settings,
)


def _zero_is_forever(value: object) -> float | None:
    return float("inf") if (days := number(value)) == 0 else days


def _duration(value: object) -> float | None:
    """Approximate days of an ISO 8601 duration; enough to order the usual ones."""
    if not isinstance(value, str):
        return None
    part = r"(?:([0-9]{1,6})%s)?"
    match = re.fullmatch(
        "P" + "".join(part % unit for unit in "YMWD")
        + "(?:T" + "".join(part % unit for unit in "HMS") + ")?", value)
    if match is None or not any(match.groups()):
        return None
    sizes = (365, 30, 7, 1, 1 / 24, 1 / 1440, 1 / 86400)
    return sum(int(amount or 0) * size for amount, size in zip(match.groups(), sizes, strict=True))


def _copies(value: object) -> frozenset[str] | None:
    """What a storage redundancy protects against; its names vary between services."""
    if not isinstance(value, str):
        return None
    text = value.lower().removeprefix("standardssd_").removeprefix("standard_").removeprefix(
        "premium_").removeprefix("premiumv2_").removeprefix("ultrassd_")
    return {
        "lrs": frozenset[str](), "local": frozenset[str](), "locallyredundant": frozenset[str](),
        "zrs": frozenset({"zone"}), "zone": frozenset({"zone"}),
        "zoneredundant": frozenset({"zone"}),
        "grs": frozenset({"region"}), "geo": frozenset({"region"}),
        "georedundant": frozenset({"region"}), "ragrs": frozenset({"region", "read"}),
        "gzrs": frozenset({"region", "zone"}), "geozone": frozenset({"region", "zone"}),
        "ragzrs": frozenset({"region", "zone", "read"}),
    }.get(text)


def _fewer_copies(before: list[object], after: list[object]) -> bool | None:
    old = _copies(before[0])
    new = _copies(after[0]) if after else frozenset[str]()
    return None if old is None or new is None else bool(old - new)


def _names(found: list[object]) -> set[str]:
    return {item.lower().replace(" ", "") for item in strings({"x": found}, "x")}


def _fewer_zones(before: list[object], after: list[object]) -> bool | None:
    """One zone only places the resource; the redundancy starts with two."""
    return len(_names(before)) >= 2 and len(_names(after)) < len(_names(before))


def _missing(before: list[object], after: list[object]) -> bool | None:
    return bool(_names(before) - _names(after))


def _gone(before: list[object], after: list[object]) -> bool | None:
    return bool(_names(before)) and not _names(after)


_WEB = ("linux_function_app linux_function_app_slot linux_web_app linux_web_app_slot "
        "windows_function_app windows_function_app_slot windows_web_app windows_web_app_slot")
_WEB_APPS = "linux_web_app linux_web_app_slot windows_web_app windows_web_app_slot"
_HDINSIGHT = ("hdinsight_hadoop_cluster hdinsight_hbase_cluster "
              "hdinsight_interactive_query_cluster hdinsight_kafka_cluster "
              "hdinsight_spark_cluster")
_MACHINES = ("linux_virtual_machine linux_virtual_machine_scale_set windows_virtual_machine "
             "windows_virtual_machine_scale_set")
_LOG_ALERTS = ("monitor_metric_alert monitor_scheduled_query_rules_alert "
               "monitor_scheduled_query_rules_alert_v2 monitor_smart_detector_alert_rule")

_ENCRYPTION = "Turns off a layer of encryption."
_OWN_KEY = "Stops using your own encryption key, and returns to one managed by Microsoft."
_BACKUPS = "Keeps backups for less time, or stops keeping some of them."
_NO_BACKUP = "Stops its backups."
_DELETED = "Keeps deleted or previous data for less time, or stops keeping it."
_LOGS = "Keeps its logs or telemetry for less time."
_EVENTS = "Keeps its messages for less time."
_COPIES = "Loses a kind of copy: in another zone, in another region or readable from it."
_ZONES = "Uses fewer availability zones."
_ZONAL = "Loses the redundancy between zones."
_FAILOVER = "Loses its automatic replacement after a failure."
_REPLICAS = "Runs with fewer replicas."
_REGIONS = "Stops being present in a region."
_MONITORING = "Turns off an alert, an audit or a log."
_SOME_LOGS = "Stops collecting some logs."
_BLOCKING = "Its firewall blocks fewer attacks or stops inspecting."
_DETECTION = "Turns off threat detection."
_IMMUTABLE = "Protects its data less against deletion or changes."
_BOOT = "Turns off a protection of the virtual machine startup."

SETTINGS = (
    *(Setting("AO-AZURE-113", "medium", _ENCRYPTION, path, kinds(names), is_false)
      for names, path in (
          (f"{_MACHINES} orchestrated_virtual_machine_scale_set", "encryption_at_host_enabled"),
          (_HDINSIGHT, "disk_encryption.encryption_at_host_enabled"),
          ("hdinsight_interactive_query_cluster hdinsight_kafka_cluster hdinsight_spark_cluster",
           "encryption_in_transit_enabled"),
          ("kubernetes_cluster", "default_node_pool.host_encryption_enabled"),
          ("kubernetes_cluster_node_pool", "host_encryption_enabled"),
          ("kusto_cluster", "disk_encryption_enabled"),
          ("kusto_cluster", "double_encryption_enabled"),
          ("mssql_database", "transparent_data_encryption_enabled"),
          ("synapse_sql_pool", "data_encrypted"),
          ("databricks_workspace storage_account", "infrastructure_encryption_enabled"),
          ("recovery_services_vault", "encryption.infrastructure_encryption_enabled"),
          ("storage_encryption_scope", "infrastructure_encryption_required"),
          ("netapp_volume", "smb3_protocol_encryption_enabled"),
          (_WEB, "end_to_end_tls_encryption_enabled"),
          ("automation_variable_bool automation_variable_datetime automation_variable_int "
           "automation_variable_object automation_variable_string", "encrypted"))),
    Setting("AO-AZURE-113", "medium", _ENCRYPTION, "disable_vpn_encryption",
            kinds("virtual_wan"), is_true),
    Setting("AO-AZURE-113", "medium", _OWN_KEY, "customer_managed_key_enabled",
            kinds("databricks_workspace"), is_false),
    Setting("AO-AZURE-113", "medium", _OWN_KEY, "customer_managed_key_enforcement_enabled",
            kinds("search_service"), is_false),
    Setting("AO-AZURE-113", "medium", _OWN_KEY, "cmk_for_query_forced",
            kinds("log_analytics_workspace"), is_false),

    Setting("AO-AZURE-114", "high", _NO_BACKUP, "protection_state",
            kinds("backup_protected_vm"), one_of("backupssuspended", "protectionstopped")),
    Setting("AO-AZURE-114", "medium", _NO_BACKUP, "backup.enabled", kinds(_WEB), is_false),
    Setting("AO-AZURE-114", "medium", _NO_BACKUP, "redis_configuration.rdb_backup_enabled",
            kinds("redis_cache"), is_false),
    Setting("AO-AZURE-114", "medium", _NO_BACKUP, "redis_configuration.aof_backup_enabled",
            kinds("redis_cache"), is_false),
    Setting("AO-AZURE-114", "medium", _DELETED, "blob_properties.versioning_enabled",
            kinds("storage_account"), is_false),

    *(Setting("AO-AZURE-115", "medium", reason, path, kinds(names), is_false)
      for names, path, reason in (
          ("app_service_environment_v3 mssql_database mssql_elasticpool spring_cloud_service",
           "zone_redundant", _ZONAL),
          ("container_app_environment container_registry dashboard_grafana "
           "notification_hub_namespace", "zone_redundancy_enabled", _ZONAL),
          ("mssql_managed_instance", "zone_redundant_enabled", _ZONAL),
          ("service_plan", "zone_balancing_enabled", _ZONAL),
          ("cosmosdb_account", "automatic_failover_enabled", _FAILOVER),
          ("managed_redis", "high_availability_enabled", _FAILOVER),
          ("data_protection_backup_vault recovery_services_vault",
           "cross_region_restore_enabled", _COPIES),
          ("horizondb_cluster mysql_flexible_server postgresql_flexible_server",
           "geo_redundant_backup_enabled", _COPIES),
          ("synapse_sql_pool", "geo_backup_policy_enabled", _COPIES))),

    Setting("AO-AZURE-116", "medium", _MONITORING, "enabled", kinds(
        f"{_LOG_ALERTS} application_insights_smart_detection_rule "
        "application_insights_standard_web_test application_insights_web_test "
        "log_analytics_data_export_rule monitor_action_group monitor_activity_log_alert "
        "monitor_scheduled_query_rules_log mssql_database_extended_auditing_policy "
        "mssql_server_extended_auditing_policy mssql_server_microsoft_support_auditing_policy "
        "network_watcher_flow_log sentinel_alert_rule_anomaly_built_in "
        "sentinel_alert_rule_anomaly_duplicate sentinel_alert_rule_fusion "
        "sentinel_alert_rule_machine_learning_behavior_analytics "
        "sentinel_alert_rule_ms_security_incident sentinel_alert_rule_nrt "
        "sentinel_alert_rule_scheduled sentinel_alert_rule_threat_intelligence"), is_false),
    Setting("AO-AZURE-116", "medium", _MONITORING, "insights.enabled",
            kinds("firewall_policy"), is_false),

    *(Setting("AO-AZURE-117", "high", _BLOCKING, path, kinds(names), is_false)
      for names, path in (
          ("cdn_frontdoor_firewall_policy frontdoor_firewall_policy", "enabled"),
          ("web_application_firewall_policy", "policy_settings.enabled"))),
    *(Setting("AO-AZURE-117", "medium", _DETECTION, path, kinds(names), weak)
      for names, path, weak in (
          ("advanced_threat_protection mssql_managed_instance_security_alert_policy",
           "enabled", is_false),
          ("mssql_server_security_alert_policy", "state", one_of("disabled")),
          ("mssql_database", "threat_detection_policy.state", one_of("disabled")),
          ("synapse_sql_pool_security_alert_policy synapse_workspace_security_alert_policy",
           "policy_state", one_of("disabled", "new")),
          ("security_center_subscription_pricing", "tier", one_of("free")),
          ("netapp_volume", "data_protection_advanced_ransomware.protection_enabled",
           is_false))),
    Setting("AO-AZURE-117", "high", _IMMUTABLE, "purge_protection_enabled",
            kinds("app_configuration key_vault key_vault_managed_hardware_security_module"),
            is_false),
    Setting("AO-AZURE-117", "high", "Allows copying its data to other tenants.",
            "data_exfiltration_protection_enabled", kinds("synapse_workspace"), is_false),
    Setting("AO-AZURE-117", "medium", "Loses its protection plan against DDoS attacks.",
            "ddos_protection_plan.enable", kinds("virtual_network"), is_false),
    Setting("AO-AZURE-117", "medium", "Loses its protection plan against DDoS attacks.",
            "ddos_protection_mode", kinds("public_ip"), one_of("disabled")),
    *(Setting("AO-AZURE-117", "medium", _BOOT, f"{prefix}{name}", kinds(names), is_false)
      for name in ("secure_boot_enabled", "vtpm_enabled")
      for names, prefix in (
          (_MACHINES, ""), ("kubernetes_cluster", "default_node_pool.security."),
          ("kubernetes_cluster_node_pool", "security."))),
)


def _flag(value: object) -> float | None:
    return float(value) if isinstance(value, bool) else None


def _closed(value: object) -> float | None:
    return float(not value) if isinstance(value, bool) else None


_DAYS, _FOREVER, _ISO = less(number), less(_zero_is_forever), less(_duration)
_INSPECTION = less(level("off", "alert", "deny"))
_WAF = less(level("detection", "prevention"))
_LOCK = less(level("disabled", "unlocked", "locked"))

COMPARISONS = (
    *(Comparison("AO-AZURE-114", "medium", _BACKUPS, path, kinds(names), loses, unset)
      for names, path, loses, unset in (
          ("mysql_flexible_server postgresql_flexible_server", "backup_retention_days",
           _DAYS, "unclear"),
          ("horizondb_cluster", "backup_retention_in_days", _DAYS, "unclear"),
          ("mssql_database", "short_term_retention_policy.retention_days", _DAYS, "unclear"),
          ("mssql_managed_database", "short_term_retention_days", _DAYS, "unclear"),
          *(("mssql_database mssql_managed_database",
             f"long_term_retention_policy.{period}_retention", _ISO, "lost")
            for period in ("weekly", "monthly", "yearly")),
          *(("backup_policy_file_share backup_policy_vm", f"retention_{period}.count",
             _DAYS, "lost") for period in ("daily", "weekly", "monthly", "yearly")),
          ("backup_policy_vm", "instant_restore_retention_days", _DAYS, "unclear"),
          ("data_protection_backup_policy_cosmosdb_account "
           "data_protection_backup_policy_data_lake_storage data_protection_backup_policy_disk",
           "default_retention_duration", _ISO, "unclear"),
          ("data_protection_backup_policy_blob_storage",
           "operational_default_retention_duration", _ISO, "lost"),
          ("data_protection_backup_policy_blob_storage",
           "vault_default_retention_duration", _ISO, "lost"),
          (_WEB, "backup.schedule.retention_period_days", _FOREVER, "lost"),
          # Unset when the account changes to the other backup type, which is no loss itself.
          ("cosmosdb_account", "backup.retention_in_hours", _DAYS, "ignore"),
          ("cosmosdb_account", "backup.tier",
           less(level("continuous7days", "continuous30days")), "ignore"))),
    *(Comparison("AO-AZURE-114", "medium", _DELETED, path, kinds(names), loses, unset)
      for names, path, loses, unset in (
          ("storage_account", "blob_properties.delete_retention_policy.days", _DAYS, "lost"),
          ("storage_account", "blob_properties.container_delete_retention_policy.days",
           _DAYS, "lost"),
          ("storage_account", "blob_properties.restore_policy.days", _DAYS, "lost"),
          ("storage_account", "share_properties.retention_policy.days", _DAYS, "lost"),
          ("app_configuration key_vault key_vault_managed_hardware_security_module",
           "soft_delete_retention_days", _DAYS, "unclear"),
          ("data_protection_backup_vault", "retention_duration_in_days", _DAYS, "unclear"),
          ("data_protection_backup_vault", "soft_delete",
           less(level("off", "on", "alwayson")), "unclear"),
          # Without a value, the data is kept forever.
          ("kusto_database", "soft_delete_period", _ISO, "ignore"))),
    *(Comparison("AO-AZURE-114", "medium", _LOGS, path, kinds(names), loses)
      for names, path, loses in (
          ("application_insights log_analytics_workspace log_analytics_workspace_table "
           "log_analytics_workspace_table_custom_log log_analytics_workspace_table_microsoft",
           "retention_in_days", _DAYS),
          ("log_analytics_workspace_table log_analytics_workspace_table_custom_log "
           "log_analytics_workspace_table_microsoft", "total_retention_in_days", _DAYS),
          ("mssql_database_extended_auditing_policy mssql_server_extended_auditing_policy "
           "synapse_sql_pool_extended_auditing_policy synapse_workspace_extended_auditing_policy",
           "retention_in_days", _FOREVER),
          ("mssql_managed_instance_security_alert_policy mssql_server_security_alert_policy "
           "synapse_sql_pool_security_alert_policy synapse_workspace_security_alert_policy",
           "retention_days", _FOREVER),
          ("network_watcher_flow_log", "retention_policy.days", _FOREVER),
          (_WEB_APPS, "logs.http_logs.file_system.retention_in_days", _FOREVER),
          (_WEB_APPS, "logs.http_logs.azure_blob_storage.retention_in_days", _FOREVER),
          (_WEB_APPS, "logs.application_logs.azure_blob_storage.retention_in_days",
           _FOREVER))),
    *(Comparison("AO-AZURE-114", "medium", _EVENTS, path, kinds(names), _DAYS)
      for names, path in (
          ("eventhub", "message_retention"),
          ("eventhub", "retention_description.retention_time_in_hours"),
          ("eventgrid_namespace_topic", "event_retention_in_days"))),

    *(Comparison("AO-AZURE-115", "medium", _COPIES, path, kinds(names), _fewer_copies, unset)
      for names, path, unset in (
          ("storage_account", "account_replication_type", "unclear"),
          ("managed_disk mssql_database mssql_managed_instance synapse_sql_pool",
           "storage_account_type", "unclear"),
          (_MACHINES, "os_disk.storage_account_type", "unclear"),
          ("data_protection_backup_vault", "redundancy", "unclear"),
          ("recovery_services_vault", "storage_mode_type", "unclear"),
          ("cosmosdb_account", "backup.storage_redundancy", "ignore"))),
    Comparison("AO-AZURE-115", "medium", _ZONES, "zones", kinds(
        "api_management application_gateway bastion_host elastic_san firewall "
        "kubernetes_cluster_node_pool kusto_cluster linux_virtual_machine_scale_set nat_gateway "
        "orchestrated_virtual_machine_scale_set public_ip public_ip_prefix redis_cache "
        "virtual_machine_scale_set windows_virtual_machine_scale_set"), _fewer_zones, "lost"),
    Comparison("AO-AZURE-115", "medium", _ZONES, "default_node_pool.zones",
               kinds("kubernetes_cluster"), _fewer_zones, "lost"),
    *(Comparison("AO-AZURE-115", "medium", _FAILOVER, path, kinds(names), less(levels), "lost")
      for names, path, levels in (
          ("mysql_flexible_server postgresql_flexible_server", "high_availability.mode",
           # Even the lowest level is lost when the block is removed.
           level("", "samezone", "zoneredundant")),
          ("mongo_cluster", "high_availability_mode",
           level("disabled", "zoneredundantpreferred")),
          ("horizondb_cluster", "read_write_pool.high_availability_mode",
           level("disabled", "anyzone", "zoneredundant")))),
    *(Comparison("AO-AZURE-115", "medium", _REPLICAS, path, kinds(names), _DAYS)
      for names, path in (
          ("search_service", "replica_count"), ("mssql_database", "read_replica_count"),
          ("mssql_elasticpool", "high_availability_replica_count"))),
    Comparison("AO-AZURE-115", "medium", _REGIONS, "geo_location.location",
               kinds("cosmosdb_account"), _missing, "lost"),
    Comparison("AO-AZURE-115", "medium", _REGIONS, "georeplications.location",
               kinds("container_registry"), _missing, "lost"),

    *(Comparison("AO-AZURE-117", "high", _BLOCKING, path, kinds(names), loses, unset)
      for names, path, loses, unset in (
          ("cdn_frontdoor_firewall_policy frontdoor_firewall_policy", "mode", _WAF, "unclear"),
          ("web_application_firewall_policy", "policy_settings.mode", _WAF, "unclear"),
          ("firewall", "threat_intel_mode", _INSPECTION, "unclear"),
          ("firewall_policy", "threat_intelligence_mode", _INSPECTION, "unclear"),
          ("firewall_policy", "intrusion_detection.mode", _INSPECTION, "lost"))),
    *(Comparison("AO-AZURE-117", "high", _IMMUTABLE, path, kinds(names), loses, unset)
      for names, path, loses, unset in (
          ("data_protection_backup_vault recovery_services_vault", "immutability",
           _LOCK, "unclear"),
          ("storage_account", "immutability_policy.state", _LOCK, "lost"),
          ("storage_container_immutability_policy", "immutability_period_in_days",
           _DAYS, "unclear"))),
    # Changing the key is a rotation; only losing it is reported.
    *(Comparison("AO-AZURE-113", "medium", _OWN_KEY, path, kinds(names), _gone, "lost")
      for names, path in (
          ("cognitive_account fluid_relay_server managed_redis mongo_cluster "
           "mysql_flexible_server postgresql_flexible_server servicebus_namespace "
           "storage_account", "customer_managed_key.key_vault_key_id"),
          ("mysql_flexible_server postgresql_flexible_server",
           "customer_managed_key.geo_backup_key_vault_key_id"),
          ("synapse_workspace", "customer_managed_key.key_versionless_id"),
          ("data_factory", "customer_managed_key_id"),
          ("healthcare_service", "cosmosdb_key_vault_key_versionless_id"),
          ("bot_service_azure_bot", "cmk_key_vault_key_url"),
          ("bot_channels_registration", "cmk_key_vault_url"),
          (_HDINSIGHT, "disk_encryption.key_vault_key_id"),
          ("kubernetes_cluster managed_disk", "disk_encryption_set_id"),
          (f"{_MACHINES} orchestrated_virtual_machine_scale_set",
           "os_disk.disk_encryption_set_id"),
          (_MACHINES, "os_disk.secure_vm_disk_encryption_set_id"),
          ("linux_virtual_machine_scale_set orchestrated_virtual_machine_scale_set "
           "windows_virtual_machine_scale_set", "data_disk.disk_encryption_set_id"),
          ("managed_disk", "secure_vm_disk_encryption_set_id"),
          ("automation_account batch_account container_registry elastic_san_volume_group",
           "encryption.key_vault_key_id"),
          ("app_configuration", "encryption.key_vault_key_identifier"),
          ("managed_lustre_file_system", "encryption_key.key_url"),
          ("healthcare_dicom_service", "encryption_key_url"),
          ("kubernetes_cluster", "key_management_service.key_vault_key_id"),
          ("container_group cosmosdb_account mssql_managed_instance_transparent_data_encryption "
           "mssql_server_transparent_data_encryption storage_encryption_scope",
           "key_vault_key_id"),
          ("mssql_database mssql_server", "transparent_data_encryption_key_vault_key_id"),
          ("databricks_workspace", "managed_disk_cmk_key_vault_key_id"),
          ("databricks_workspace", "managed_services_cmk_key_vault_key_id"),
          ("redhat_openshift_cluster", "main_profile.disk_encryption_set_id"),
          ("redhat_openshift_cluster", "worker_profile.disk_encryption_set_id"))),
    Comparison("AO-AZURE-113", "medium", _OWN_KEY, "encryption_key_source",
               kinds("netapp_volume"), less(level("microsoft.netapp", "microsoft.keyvault")),
               "unclear"),
    Comparison("AO-AZURE-117", "medium", _DETECTION,
               "microsoft_defender.log_analytics_workspace_id", kinds("kubernetes_cluster"),
               _gone, "lost"),
    Comparison("AO-AZURE-117", "medium", "Its machines can go out to the internet by default.",
               "default_outbound_access_enabled", kinds("subnet"), less(_closed), "lost"),
    Comparison("AO-AZURE-117", "medium", "Its value stops being secret, and others can read it.",
               "secret", kinds("api_management_named_value"), less(_flag), "lost"),
)

_BY_KIND = by_kind(SETTINGS)
_COMPARED = compared_by_kind(COMPARISONS)


def _severe(item: Resource) -> bool:
    """Severities 0 and 1 are the critical and error levels of Azure Monitor."""
    found = values(item.before, "severity") + values(item.after, "severity")
    return any(str(value).lower().removeprefix("sev") in ("0", "1") for value in found
               if not isinstance(value, bool))


def _switched_off(item: Resource) -> Iterator[Signal]:
    severe = item.kind in kinds(_LOG_ALERTS) and _severe(item)
    for signal in weak_settings(item, _BY_KIND):
        yield (Signal("high", signal.rule_id, "Turns off an alert of severity 0 or 1.")
               if severe and signal.reason == _MONITORING else signal)


def _diagnostics(item: Resource) -> Iterator[Signal]:
    if item.kind != "azurerm_monitor_diagnostic_setting":
        return

    def logs(value: object) -> set[str]:
        return {name.lower() for key in ("category", "category_group")
                for name in strings(value, f"enabled_log.{key}")}

    before, after = logs(item.before), logs(item.after)
    if before and is_unknown(item.unknown, "enabled_log"):
        yield unclear("AO-AZURE-116")
    elif before - after and "alllogs" not in after:
        yield Signal("medium", "AO-AZURE-116", _SOME_LOGS)


def _gateway_firewall(item: Resource) -> Iterator[Signal]:
    """An application gateway is protected by its own block or by a separate policy."""
    if item.kind != "azurerm_application_gateway":
        return

    def grade(value: object) -> int:
        if strings(value, "firewall_policy_id"):
            # The mode is in the policy, which has its own rule.
            return 2
        if True not in values(value, "waf_configuration.enabled"):
            return 0
        modes = [mode.lower() for mode in strings(value, "waf_configuration.firewall_mode")]
        return 2 if modes == ["prevention"] else 1

    before = grade(item.before)
    if before and grade(item.after) < before:
        if any(is_unknown(item.unknown, name)
               for name in ("firewall_policy_id", "waf_configuration")):
            yield unclear("AO-AZURE-117")
        else:
            yield Signal("high", "AO-AZURE-117", _BLOCKING)


_SIGN_IN = ("auth_settings.enabled", "auth_settings_v2.auth_enabled")


def _sign_in(item: Resource) -> Iterator[Signal]:
    """App Service has two generations of this setting; moving between them loses nothing."""
    if item.kind not in kinds(f"function_app_flex_consumption {_WEB}"):
        return
    if (any(True in values(item.before, path) for path in _SIGN_IN)
            and not any(True in values(item.after, path) for path in _SIGN_IN)):
        if any(is_unknown(item.unknown, path) for path in _SIGN_IN):
            yield unclear("AO-AZURE-117")
        else:
            yield Signal("high", "AO-AZURE-117", "Stops asking its users to sign in.")


def signals(item: Resource) -> Iterator[Signal]:
    if item.new:
        return
    yield from compare(item, _COMPARED)
    for check in (_switched_off, _diagnostics, _gateway_firewall, _sign_in):
        yield from check(item)
