"""Azure settings that decide how much a resource can do: size, instances and storage.

The names of the sizes follow different rules in each service, so each one has its own reader.
What cannot be compared, such as two purchase models of a database, is reported as such.
"""

import re
from collections.abc import Callable, Iterator

from andesops.rules.evidence import (
    Comparison,
    Loses,
    Resource,
    Signal,
    compare,
    compared_by_kind,
    is_unknown,
    kinds,
    less,
    level,
    number,
    strings,
    unclear,
    values,
)

# What two sizes must share to be compared, and what must not go down.
Size = tuple[str, tuple[float, ...]]


def _smaller(read: Callable[[str], Size | None], *, ordered: bool = False) -> Loses:
    """With `ordered`, a value matters only if the ones before it are the same."""
    def loses(before: list[object], after: list[object]) -> bool | None:
        old = read(before[0].lower()) if isinstance(before[0], str) else None
        new = read(after[0].lower()) if after and isinstance(after[0], str) else None
        if old is None or new is None or old[0] != new[0]:
            return None
        return new[1] < old[1] if ordered else any(
            b < a for a, b in zip(old[1], new[1], strict=True))
    return loses


# Series whose number is not the number of processors.
_OLD_CORES = {
    "a": {0: 1, 1: 1, 2: 2, 3: 4, 4: 8, 5: 2, 6: 4, 7: 8, 8: 8, 9: 16, 10: 8, 11: 16},
    "d": {1: 1, 2: 2, 3: 4, 4: 8, 5: 16, 11: 2, 12: 4, 13: 8, 14: 16, 15: 20},
    "g": {1: 2, 2: 4, 3: 8, 4: 16, 5: 32},
}


def _machine(name: str) -> Size | None:
    """Processors of a virtual machine, and whether it can use them all the time."""
    match = re.fullmatch(
        r"(?:standard|basic)_([a-z]+)([0-9]{1,4})(?:-([0-9]{1,4}))?([a-z]*)((?:_[a-z0-9]+)*)", name)
    if match is None:
        return None
    family, count, limited, _, rest = match.groups()
    cores = int(limited or count)
    versions = re.findall(r"_v([0-9]+)", rest)
    old = _OLD_CORES.get(family[0]) if family in ("a", "d", "ds", "g", "gs") else None
    # The name of the A series says the processors since its version 2, and the D series since 3.
    if old and not limited and int(versions[-1] if versions else 1) < 2 + (family[0] == "d"):
        if cores not in old:
            return None
        cores = old[cores]
    return "machine", (cores, 0 if family[0] == "b" else 1)


def _flexible_server(name: str) -> Size | None:
    tier, _, machine = name.partition("_")
    size = _machine(machine)
    if tier not in ("b", "gp", "mo") or size is None:
        return None
    return "server", (("b", "gp", "mo").index(tier), size[1][0])


_DTU = {"basic": (0, 5), "s0": (1, 10), "s1": (1, 20), "s2": (1, 50), "s3": (1, 100),
        "s4": (1, 200), "s6": (1, 400), "s7": (1, 800), "s9": (1, 1600), "s12": (1, 3000),
        "p1": (2, 125), "p2": (2, 250), "p4": (2, 500), "p6": (2, 1000), "p11": (2, 1750),
        "p15": (2, 4000)}


def _database(name: str) -> Size | None:
    if name in _DTU:
        return "dtu", _DTU[name]
    if match := re.fullmatch(r"dw([0-9]{3,5})c", name):
        return "warehouse", (int(match[1]),)
    match = re.fullmatch(r"(gp|bc|hs)(?:_s)?_[a-z0-9]+_([0-9]{1,3})", name)
    if match is None:
        return None
    # Hyperscale stores data in another way, so its tier is neither above nor below.
    return ("hyperscale" if match[1] == "hs" else "vcore"), (
        1 if match[1] == "bc" else 0, int(match[2]))


def _app_plan(name: str) -> Size | None:
    if name in ("f1", "d1", "shared", "free"):
        return "app", (0 if name in ("f1", "free") else 1, 0)
    if name == "y1":
        # The consumption plan of Functions; the elastic one keeps instances ready.
        return "ep", (0, 0)
    match = re.fullmatch(r"(b|s|p|i|ep|ws)([0-9])(m?)(?:v([2-4]))?", name)
    if match is None:
        return None
    family, count, version = match[1], int(match[2]), int(match[4] or 1)
    # Each step doubles the processors; some series start with two.
    double = (family == "p" and version >= 3) or (family == "i" and version >= 2)
    cores = 1 if count == 0 else 2 ** (count if double else count - 1)
    tiers = {"b": 2, "s": 3, "p": 4}
    return ("app" if family in tiers else family), (tiers.get(family, 0), cores)


def _gateway(name: str) -> Size | None:
    name = name.removesuffix("az")
    if match := re.fullmatch(r"vpngw([1-5])", name):
        return "vpn", (int(match[1]),)
    if name == "basic":
        return "vpn", (0,)
    route = {"standard": 1, "ergw1": 1, "highperformance": 2, "ergw2": 2,
             "ultraperformance": 3, "ergw3": 3}
    return ("route", (route[name],)) if name in route else None


def _api_management(name: str) -> Size | None:
    match = re.fullmatch(r"(developer|basic|standard|premium)(v2)?_([0-9]{1,3})", name)
    if match is None:
        return None
    tier = ("developer", "basic", "standard", "premium").index(match[1])
    return f"api{match[2] or ''}", (tier, int(match[3]))


def _iot_hub(name: str) -> Size | None:
    match = re.fullmatch(r"([fbs])([1-3])", name)
    return ("iot", ("fbs".index(match[1]), int(match[2]))) if match else None


def _numbered(pattern: str) -> Callable[[str], Size | None]:
    """Sizes with a common name and a number, such as F64 or Balanced_B10."""
    def read(name: str) -> Size | None:
        match = re.fullmatch(pattern, name)
        return (match[1], (int(match[2]),)) if match else None
    return read


def _disk(value: object) -> float | None:
    names = ("standard", "standardssd", "premium", "premiumv2", "ultrassd")
    name = value.lower().partition("_")[0] if isinstance(value, str) else ""
    return names.index(name) if name in names else None


def _quota(value: object) -> float | None:
    """A daily limit, where -1 means that there is none."""
    return float("inf") if (found := number(value)) == -1 else found


def _memory(value: object) -> float | None:
    match = re.fullmatch(r"([0-9]{1,4}(?:\.[0-9]{1,3})?)gi", value.lower()) if isinstance(
        value, str) else None
    return float(match[1]) if match else number(value)


def _any_less(read: Callable[[object], float | None]) -> Loses:
    """For a list, such as the containers of an application."""
    def loses(before: list[object], after: list[object]) -> bool | None:
        old, new = [read(item) for item in before], [read(item) for item in after]
        if len(old) != len(new):
            return None
        pairs = [(a, b) for a, b in zip(old, new, strict=True) if a is not None and b is not None]
        if any(b < a for a, b in pairs):
            return True
        return False if len(pairs) == len(old) else None
    return loses


_SIZE = "Moves to a smaller size or a lower tier."
_UNITS = "Runs with less capacity: fewer instances, units or processors."
_LIMIT = "Can grow less than before when the demand goes up."
_STORAGE = "Has less storage, or slower storage."
_INGESTION = "Accepts less data each day, and discards the rest."
_RESTART = "Changes its size, which restarts it."
_UNCLEAR = "Whether it loses capacity"

_COUNT, _LIST = less(number), _any_less(number)
_THREE = less(level("basic", "standard", "premium"))
_COSMOS = ("cosmosdb_cassandra_keyspace cosmosdb_cassandra_table cosmosdb_gremlin_database "
           "cosmosdb_gremlin_graph cosmosdb_mongo_collection cosmosdb_mongo_database "
           "cosmosdb_sql_container cosmosdb_sql_database cosmosdb_table")
_WEB = ("linux_function_app linux_function_app_slot linux_web_app linux_web_app_slot "
        "windows_function_app windows_function_app_slot windows_web_app windows_web_app_slot")

COMPARISONS = tuple(
    # A value that is no longer set often passes to a scaling rule, which is compared too.
    Comparison("AO-AZURE-119", "medium", reason, path, kinds(names), loses, "ignore", same)
    for reason, names, path, loses, same in (
        (_SIZE, "linux_virtual_machine windows_virtual_machine", "size", _smaller(_machine), ""),
        (_SIZE, "linux_virtual_machine_scale_set windows_virtual_machine_scale_set", "sku",
         _smaller(_machine), ""),
        (_SIZE, "kubernetes_cluster_node_pool virtual_machine", "vm_size", _smaller(_machine), ""),
        (_SIZE, "virtual_machine_scale_set", "sku.name", _smaller(_machine), ""),
        (_SIZE, "kubernetes_cluster", "default_node_pool.vm_size", _smaller(_machine), ""),
        (_SIZE, "mysql_flexible_server postgresql_flexible_server", "sku_name",
         _smaller(_flexible_server), ""),
        (_SIZE, "mssql_database synapse_sql_pool", "sku_name", _smaller(_database), ""),
        (_SIZE, "mssql_managed_instance", "sku_name", less(lambda value: level("gp", "bc")(
            value.partition("_")[0] if isinstance(value, str) else None)), ""),
        (_SIZE, "service_plan", "sku_name", _smaller(_app_plan), ""),
        (_SIZE, "virtual_network_gateway", "sku", _smaller(_gateway), ""),
        (_SIZE, "api_management", "sku_name", _smaller(_api_management, ordered=True), ""),
        (_SIZE, "iothub", "sku.name", _smaller(_iot_hub), ""),
        (_SIZE, "fabric_capacity", "sku.name", _smaller(_numbered("(f)([0-9]{1,4})")), ""),
        (_SIZE, "powerbi_embedded", "sku_name", _smaller(_numbered("(a)([0-9])")), ""),
        (_SIZE, "mongo_cluster", "compute_tier", _smaller(_numbered("(m)([0-9]{1,3})")), ""),
        (_SIZE, "managed_redis", "sku_name", _smaller(_numbered("([a-z]+_[a-z])([0-9]{1,4})")),
         ""),
        (_SIZE, "container_registry eventhub_namespace servicebus_namespace", "sku", _THREE, ""),
        (_SIZE, "firewall", "sku_tier", _THREE, ""),
        (_SIZE, "bastion_host", "sku", less(level("developer", "basic", "standard", "premium")),
         ""),
        (_SIZE, "kubernetes_cluster", "sku_tier", less(level("free", "standard", "premium")), ""),
        (_SIZE, "app_configuration", "sku", less(level("free", "developer", "standard",
                                                       "premium")), ""),
        (_SIZE, "search_service", "sku", less(level("free", "basic", "standard", "standard2",
                                                    "standard3")), ""),

        (_UNITS, "linux_virtual_machine_scale_set orchestrated_virtual_machine_scale_set "
         "windows_virtual_machine_scale_set", "instances", _COUNT, ""),
        (_UNITS, "application_gateway virtual_machine_scale_set", "sku.capacity", _COUNT, ""),
        (_UNITS, "cognitive_deployment iothub kusto_cluster signalr_service web_pubsub_socketio",
         "sku.capacity", _COUNT, "sku.name"),
        (_UNITS, "eventhub_namespace nginx_deployment servicebus_namespace web_pubsub",
         "capacity", _COUNT, "sku"),
        (_UNITS, "kubernetes_cluster", "default_node_pool.node_count", _COUNT, ""),
        (_UNITS, "kubernetes_cluster", "default_node_pool.min_count", _COUNT, ""),
        (_UNITS, "cosmosdb_postgresql_cluster kubernetes_cluster_node_pool", "node_count",
         _COUNT, ""),
        (_UNITS, "kubernetes_cluster_node_pool", "min_count", _COUNT, ""),
        (_UNITS, "cosmosdb_postgresql_cluster", "node_vcores", _COUNT, ""),
        (_UNITS, "cosmosdb_postgresql_cluster", "coordinator_vcore_count", _COUNT, ""),
        (_UNITS, "mssql_managed_instance", "vcores", _COUNT, ""),
        (_UNITS, "service_plan", "worker_count", _COUNT, ""),
        (_UNITS, _WEB, "site_config.worker_count", _COUNT, ""),
        (_UNITS, "application_gateway", "autoscale_configuration.min_capacity", _COUNT, ""),
        (_UNITS, "monitor_autoscale_setting", "profile.capacity.minimum", _LIST, ""),
        (_UNITS, _COSMOS, "throughput", _COUNT, ""),
        (_UNITS, "bastion_host express_route_gateway", "scale_units", _COUNT, ""),
        (_UNITS, "vpn_gateway", "scale_unit", _COUNT, ""),
        (_UNITS, "express_route_circuit", "bandwidth_in_mbps", _COUNT, ""),
        (_UNITS, "virtual_hub", "virtual_router_auto_scale_min_capacity", _COUNT, ""),
        (_UNITS, "stream_analytics_job", "streaming_units", _COUNT, ""),
        (_UNITS, "stream_analytics_cluster", "streaming_capacity", _COUNT, ""),
        (_UNITS, "search_service", "partition_count", _COUNT, ""),
        (_UNITS, "container_app", "template.min_replicas", _COUNT, ""),
        (_UNITS, "container_app", "template.container.cpu", _LIST, ""),
        (_UNITS, "container_app", "template.container.memory", _any_less(_memory), ""),

        (_LIMIT, "kubernetes_cluster", "default_node_pool.max_count", _COUNT, ""),
        (_LIMIT, "kubernetes_cluster_node_pool", "max_count", _COUNT, ""),
        (_LIMIT, "application_gateway", "autoscale_configuration.max_capacity", _COUNT, ""),
        (_LIMIT, "monitor_autoscale_setting", "profile.capacity.maximum", _LIST, ""),
        (_LIMIT, _COSMOS, "autoscale_settings.max_throughput", _COUNT, ""),
        (_LIMIT, "eventhub_namespace", "maximum_throughput_units", _COUNT, "sku"),
        (_LIMIT, "function_app_flex_consumption", "maximum_instance_count", _COUNT, ""),
        (_LIMIT, "service_plan", "maximum_elastic_worker_count", _COUNT, "sku_name"),
        (_LIMIT, "container_app", "template.max_replicas", _COUNT, ""),

        (_STORAGE, "mssql_database mssql_elasticpool", "max_size_gb", _COUNT, ""),
        (_STORAGE, "mongo_cluster mssql_managed_instance", "storage_size_in_gb", _COUNT, ""),
        (_STORAGE, "mssql_managed_instance postgresql_flexible_server", "storage_iops",
         _COUNT, ""),
        (_STORAGE, "postgresql_flexible_server", "storage_mb", _COUNT, ""),
        (_STORAGE, "postgresql_flexible_server", "storage_throughput", _COUNT, ""),
        (_STORAGE, "postgresql_flexible_server", "storage_tier",
         _smaller(_numbered("(p)([0-9]{1,2})")), ""),
        (_STORAGE, "mysql_flexible_server", "storage.size_gb", _COUNT, ""),
        (_STORAGE, "mysql_flexible_server", "storage.iops", _COUNT, ""),
        (_STORAGE, "cosmosdb_postgresql_cluster", "node_storage_quota_in_mb", _COUNT, ""),
        (_STORAGE, "cosmosdb_postgresql_cluster", "coordinator_storage_quota_in_mb", _COUNT, ""),
        (_STORAGE, "storage_share", "quota", _COUNT, ""),
        (_STORAGE, "netapp_volume", "storage_quota_in_gb", _COUNT, ""),
        (_STORAGE, "netapp_pool", "size_in_tb", _COUNT, ""),
        (_STORAGE, "managed_disk", "disk_size_gb", _COUNT, ""),
        (_STORAGE, "managed_disk", "disk_iops_read_write", _COUNT, ""),
        (_STORAGE, "managed_disk", "disk_mbps_read_write", _COUNT, ""),
        (_STORAGE, "managed_disk", "storage_account_type", less(_disk), ""),
        (_STORAGE, "linux_virtual_machine windows_virtual_machine",
         "os_disk.storage_account_type", less(_disk), ""),

        (_INGESTION, "log_analytics_workspace", "daily_quota_gb", less(_quota), ""),
    ))

_COMPARED = compared_by_kind(COMPARISONS)

# Azure restarts them to change the size.
RESTARTED = {kind: path for names, path in (
    ("linux_virtual_machine windows_virtual_machine", "size"), ("virtual_machine", "vm_size"),
    ("mysql_flexible_server postgresql_flexible_server", "sku_name"),
) for kind in kinds(names)}


def _restart(item: Resource) -> Iterator[Signal]:
    path = RESTARTED.get(item.kind)
    if path is None:
        return
    before, after = (strings(value, path) for value in (item.before, item.after))
    if before and after and before[0].lower() != after[0].lower():
        yield Signal("medium", "AO-AZURE-120", _RESTART)


_REDIS_GB = {"c": (0.25, 1, 2.5, 6, 13, 26, 53), "p": (0, 6, 13, 26, 53, 120)}


def _redis(item: Resource) -> Iterator[Signal]:
    """The memory of a cache depends on its family; six is large in one and small in the other."""
    if item.kind != "azurerm_redis_cache":
        return
    names = ("family", "capacity", "sku_name", "shard_count")

    def read(value: object) -> tuple[float, float] | None:
        family, size, tier, shards = (next(iter(values(value, name)), None) for name in names)
        sizes = _REDIS_GB.get(family.lower(), ()) if isinstance(family, str) else ()
        rank = level("basic", "standard", "premium")(tier)
        if not isinstance(size, int) or not 0 <= size < len(sizes) or rank is None:
            return None
        return rank, sizes[size] * max(number(shards) or 1, 1)

    before, after = read(item.before), read(item.after)
    if before is None or before == after:
        return
    if after is None or any(is_unknown(item.unknown, name) for name in names):
        yield unclear("AO-AZURE-119", _UNCLEAR)
    elif after[0] < before[0] or after[1] < before[1]:
        yield Signal("medium", "AO-AZURE-119", _SIZE)


def _elastic_pool(item: Resource) -> Iterator[Signal]:
    """The capacity counts processors or DTU, depending on the tier."""
    if item.kind != "azurerm_mssql_elasticpool":
        return

    def read(value: object) -> tuple[bool, float, float] | None:
        tiers = ("basic", "standard", "premium", "generalpurpose", "businesscritical")
        tier = level(*tiers)(next(iter(values(value, "sku.tier")), None))
        size = number(next(iter(values(value, "sku.capacity")), None))
        return None if tier is None or size is None else (tier >= 3, tier, size)

    before, after = read(item.before), read(item.after)
    if before is None or before == after:
        return
    if after is None or is_unknown(item.unknown, "sku") or before[0] != after[0]:
        yield unclear("AO-AZURE-119", _UNCLEAR)
    elif after[1] < before[1] or after[2] < before[2]:
        yield Signal("medium", "AO-AZURE-119", _SIZE)


def signals(item: Resource) -> Iterator[Signal]:
    if item.new:
        return
    yield from compare(item, _COMPARED, _UNCLEAR)
    for check in (_restart, _redis, _elastic_pool):
        yield from check(item)
