"""Azure settings that a change makes less safe, by comparing before and after.

Values are read in memory only. What leaves this module is a rule and a fixed sentence.

A setting is reported when the plan weakens it. New resources are reported only by rules
marked with `new=True`: those describe an exposure that is rarely intended. What was already
weak is not the effect of this change, and static scanners cover it.
"""

import ipaddress
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from andesops import azure


@dataclass(frozen=True, slots=True)
class Signal:
    attention: str
    rule_id: str
    reason: str


@dataclass(frozen=True, slots=True)
class Setting:
    """One attribute whose value can be weak; `weak` returns None if it cannot tell."""

    rule_id: str
    attention: str
    reason: str
    path: str
    kinds: frozenset[str]
    weak: Callable[[object], bool | None]
    new: bool = False


@dataclass(frozen=True, slots=True)
class _Resource:
    kind: str
    # Empty for a new resource.
    before: dict[str, Any]
    after: dict[str, Any]
    unknown: dict[str, Any]
    new: bool


def _values(value: object, path: str) -> list[object]:
    """Every value at a dotted path; nested blocks are lists of objects."""
    found = [value]
    for name in path.split("."):
        found = [item[name] for item in _flat(found) if isinstance(item, dict) and name in item]
    return found


def _flat(values: Iterable[object]) -> Iterator[object]:
    for value in values:
        if isinstance(value, list):
            yield from _flat(value)
        else:
            yield value


def _strings(value: object, path: str) -> list[str]:
    return [item for item in _flat(_values(value, path)) if isinstance(item, str) and item]


def _is_unknown(mask: object, path: str) -> bool:
    """Whether the value, one of its parts or a block that contains it is not known yet."""
    level = [mask]
    for name in path.split("."):
        items = list(_flat(level))
        if any(item is True for item in items):
            return True
        level = [item[name] for item in items if isinstance(item, dict) and name in item]
    return any(_any_true(item) for item in level)


def _any_true(mask: object) -> bool:
    if isinstance(mask, dict):
        return any(_any_true(item) for item in mask.values())
    if isinstance(mask, list):
        return any(_any_true(item) for item in mask)
    return mask is True


def _true(value: object) -> bool | None:
    return bool(value) if value is None or isinstance(value, bool) else None


def _false(value: object) -> bool | None:
    return not value if value is None or isinstance(value, bool) else None


def _public(value: object) -> bool | None:
    """Unset is not assumed to be closed: Azure usually enables public access by default."""
    if isinstance(value, bool):
        return value
    return value.lower().startswith("enabled") if isinstance(value, str) and value else None


def _old_tls(value: object) -> bool | None:
    if not isinstance(value, str):
        return None
    if "disabled" in value.lower():
        return True
    version = re.search(r"([0-9])[._]?([0-9])", value)
    return (int(version[1]), int(version[2])) < (1, 2) if version else None


def _one_of(*weak: str) -> Callable[[object], bool | None]:
    def check(value: object) -> bool | None:
        return value.lower() in weak if isinstance(value, str) and value else None
    return check


def _kinds(names: str) -> frozenset[str]:
    return frozenset(f"azurerm_{name}" for name in names.split())


_WEB = ("linux_function_app linux_function_app_slot linux_web_app linux_web_app_slot "
        "windows_function_app windows_function_app_slot windows_web_app windows_web_app_slot")
_SITES = f"function_app_flex_consumption {_WEB}"

_OPEN = "Becomes reachable from public networks; it was closed before."
_TELEMETRY = "Its telemetry becomes reachable from public networks; it was closed before."
_KEYS = "Starts allowing access with keys, passwords or local accounts."
_TLS = "Starts accepting TLS versions older than 1.2."
_HTTP = "Starts accepting connections without encryption."
_PUBLISH = "Starts allowing publishing with a user name and password."
_NESTED = "Allows its containers to be made public."
_ANONYMOUS = "Allows reading its content or connecting without signing in."

SETTINGS = (
    Setting("AO-AZURE-102", "high", _OPEN, "public_network_access_enabled",
            azure.PUBLIC_ACCESS_FLAG, _public),
    Setting("AO-AZURE-102", "high", _OPEN, "public_network_access",
            azure.PUBLIC_ACCESS_MODE, _public),
    Setting("AO-AZURE-102", "high", _OPEN, "public_network_enabled",
            _kinds("data_factory purview_account"), _public),
    Setting("AO-AZURE-102", "high", _OPEN, "network_rule_set.public_network_access_enabled",
            _kinds("servicebus_namespace"), _public),
    Setting("AO-AZURE-102", "high", _OPEN, "network_rulesets.public_network_access_enabled",
            _kinds("eventhub_namespace"), _public),
    Setting("AO-AZURE-102", "high", _OPEN, "public_data_endpoint_enabled",
            _kinds("mssql_managed_instance"), _public),
    *(Setting("AO-AZURE-102", "medium", _TELEMETRY, path, _kinds(kind), _public)
      for kind, path in (
          ("application_insights", "internet_ingestion_enabled"),
          ("application_insights", "internet_query_enabled"),
          ("log_analytics_workspace", "internet_ingestion_access_type"),
          ("log_analytics_workspace", "internet_query_access_type"))),

    Setting("AO-AZURE-103", "high", _ANONYMOUS, "container_access_type",
            _kinds("storage_container"), _one_of("blob", "container"), new=True),
    Setting("AO-AZURE-103", "high", _ANONYMOUS, "anonymous_pull_enabled",
            _kinds("container_registry"), _true, new=True),
    Setting("AO-AZURE-103", "high", _ANONYMOUS, "anonymous_connections_enabled",
            _kinds("web_pubsub_hub"), _true, new=True),
    Setting("AO-AZURE-103", "medium", _NESTED, "allow_nested_items_to_be_public",
            _kinds("storage_account"), _true, new=True),

    Setting("AO-AZURE-106", "medium", _KEYS, "local_auth_enabled", _kinds(
        "app_configuration cognitive_account eventgrid_domain eventgrid_topic "
        "machine_learning_compute_cluster machine_learning_compute_instance "
        "machine_learning_synapse_spark servicebus_namespace signalr_service web_pubsub "
        "web_pubsub_socketio"), _true),
    Setting("AO-AZURE-106", "medium", _KEYS, "local_authentication_enabled", _kinds(
        "application_insights automation_account bot_service_azure_bot cosmosdb_account "
        "eventgrid_partner_namespace eventhub_namespace iothub log_analytics_workspace "
        "maps_account search_service"), _true),
    *(Setting("AO-AZURE-106", "medium", _KEYS, path, _kinds(kinds), _true)
      for kinds, path in (
          ("storage_account", "shared_access_key_enabled"),
          ("storage_account", "local_user_enabled"),
          ("container_registry", "admin_enabled"),
          ("redis_cache", "access_keys_authentication_enabled"),
          ("managed_redis", "default_database.access_keys_authentication_enabled"),
          ("dashboard_grafana", "api_key_enabled"),
          ("postgresql_flexible_server", "authentication.password_auth_enabled"))),
    *(Setting("AO-AZURE-106", "medium", _KEYS, path, _kinds(kinds), _false)
      for kinds, path in (
          ("kubernetes_cluster", "local_account_disabled"),
          ("linux_virtual_machine linux_virtual_machine_scale_set",
           "disable_password_authentication"),
          ("virtual_machine virtual_machine_scale_set",
           "os_profile_linux_config.disable_password_authentication"),
          ("orchestrated_virtual_machine_scale_set",
           "os_profile.linux_configuration.disable_password_authentication"),
          ("mssql_server", "azuread_administrator.azuread_authentication_only"),
          ("mssql_managed_instance",
           "azure_active_directory_administrator.azuread_authentication_only_enabled"),
          ("mssql_managed_instance_active_directory_administrator synapse_workspace",
           "azuread_authentication_only"))),

    *(Setting("AO-AZURE-107", "medium", _TLS, path, _kinds(kinds), _old_tls)
      for kinds, path in (
          ("eventgrid_domain eventgrid_topic eventhub_namespace mssql_managed_instance "
           "mssql_server redis_cache servicebus_namespace", "minimum_tls_version"),
          ("iothub storage_account", "min_tls_version"),
          ("cosmosdb_account", "minimal_tls_version"),
          ("hdinsight_hadoop_cluster hdinsight_hbase_cluster hdinsight_interactive_query_cluster "
           "hdinsight_kafka_cluster hdinsight_spark_cluster", "tls_min_version"),
          (_SITES, "site_config.minimum_tls_version"),
          (_SITES, "site_config.scm_minimum_tls_version"),
          ("logic_app_standard", "site_config.min_tls_version"),
          ("logic_app_standard", "site_config.scm_min_tls_version"))),

    *(Setting("AO-AZURE-108", "medium", _HTTP, path, _kinds(kinds), weak)
      for kinds, path, weak in (
          (f"{_SITES} logic_app_standard spring_cloud_app spring_cloud_gateway",
           "https_only", _false),
          ("spring_cloud_api_portal", "https_only_enabled", _false),
          ("storage_account", "https_traffic_only_enabled", _false),
          ("cdn_frontdoor_route", "https_redirect_enabled", _false),
          ("redis_cache", "non_ssl_port_enabled", _true),
          ("cdn_endpoint", "is_http_allowed", _true),
          ("container_app", "ingress.allow_insecure_connections", _true),
          ("managed_redis", "default_database.client_protocol", _one_of("plaintext")))),

    *(Setting("AO-AZURE-111", "medium", "Turns on remote debugging.", path, _kinds(kinds), _true)
      for kinds, path in (
          (_SITES, "site_config.remote_debugging_enabled"),
          ("app_service_environment_v3", "remote_debugging_enabled"))),
    *(Setting("AO-AZURE-111", "medium", _PUBLISH, path, _kinds(kinds), _true)
      for kinds, path in (
          (f"{_WEB} logic_app_standard", "ftp_publish_basic_authentication_enabled"),
          (_SITES, "webdeploy_publish_basic_authentication_enabled"),
          ("logic_app_standard", "scm_publish_basic_authentication_enabled"))),
    Setting("AO-AZURE-111", "medium", "Starts accepting file transfers without encryption.",
            "site_config.ftps_state", _kinds(f"{_WEB} logic_app_standard"),
            _one_of("allallowed")),
)

_BY_KIND: dict[str, list[Setting]] = {}
for _setting in SETTINGS:
    for _kind in _setting.kinds:
        _BY_KIND.setdefault(_kind, []).append(_setting)

PUBLIC_PATHS = tuple(dict.fromkeys(
    item.path for item in SETTINGS if item.rule_id == "AO-AZURE-102" and item.reason == _OPEN))


def _unclear(rule_id: str, what: str) -> Signal:
    return Signal("medium", rule_id, f"{what} cannot be determined from the plan.")


def _settings(item: _Resource) -> Iterator[Signal]:
    for setting in _BY_KIND.get(item.kind, ()):
        if item.new and not setting.new:
            continue
        before = [setting.weak(value) for value in _values(item.before, setting.path)]
        if not item.new and (not before or before.count(False) != len(before)):
            # Already weak, or nothing proves that it was not: do not blame this change.
            continue
        if _is_unknown(item.unknown, setting.path):
            yield _unclear(setting.rule_id, "Whether it weakens an access or encryption setting")
            continue
        after = [setting.weak(value) for value in _values(item.after, setting.path)]
        if True in after:
            limited = setting.reason == _OPEN and _default_denied(item)
            yield (Signal("medium", setting.rule_id,
                          "Becomes reachable from the public networks that its firewall allows.")
                   if limited else Signal(setting.attention, setting.rule_id, setting.reason))
        elif None in after and not item.new:
            yield _unclear(setting.rule_id, "Whether it weakens an access or encryption setting")


def _closed(item: _Resource) -> bool:
    """The resource will accept no public traffic, so its IP rules have no effect."""
    checks = [_public(value) for path in PUBLIC_PATHS
              for value in _values(item.after, path) if value is not None]
    return bool(checks) and all(check is False for check in checks)


def _default_denied(item: _Resource) -> bool:
    path = azure.DEFAULT_ACTIONS.get(item.kind)
    if path is None or _is_unknown(item.unknown, path):
        return False
    actions = _strings(item.after, path)
    return bool(actions) and all(action.lower() == "deny" for action in actions)


def _is_wide(prefixes: Iterable[str]) -> bool:
    """Any source, or ranges so wide that they must include public addresses.

    Ranges are joined first, so splitting the internet in two halves does not hide it.
    """
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for prefix in prefixes:
        if prefix.strip().lower() in ("*", "internet", "any"):
            return True
        network = _network(prefix)
        if isinstance(network, ipaddress.IPv4Network):
            v4.append(network)
        elif network is not None:
            v6.append(network)
    # Private ranges are at most a /8 in IPv4 and a /7 in IPv6.
    return (any(net.prefixlen < 8 for net in ipaddress.collapse_addresses(v4))
            or any(net.prefixlen < 7 for net in ipaddress.collapse_addresses(v6)))


def _network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


# Management ports: Secure Shell and Remote Desktop.
PORTS = (22, 3389)
_RULE_FIELDS = (
    "access", "direction", "protocol", "priority",
    "source_address_prefix", "source_address_prefixes",
    "source_application_security_group_ids",
    "destination_address_prefix", "destination_address_prefixes",
    "destination_application_security_group_ids",
    "destination_port_range", "destination_port_ranges",
)


def _has_port(rule: dict[str, Any], port: int) -> bool:
    ranges = _strings(rule, "destination_port_range") + _strings(rule, "destination_port_ranges")
    for text in ranges:
        if text.strip() == "*":
            return True
        limits = re.fullmatch(r"\s*([0-9]{1,5})\s*(?:-\s*([0-9]{1,5})\s*)?", text)
        if limits and int(limits[1]) <= port <= int(limits[2] or limits[1]):
            return True
    return False


def _exposed_ports(rules: Iterable[object]) -> set[int]:
    """Management ports that the internet can reach, following the priority of the rules."""
    inbound = [rule for rule in rules if isinstance(rule, dict)
               and str(rule.get("direction")).lower() == "inbound"
               and str(rule.get("protocol")).lower() in ("*", "tcp")]
    inbound.sort(key=lambda rule: rule["priority"]
                 if isinstance(rule.get("priority"), int) else 0)
    exposed = set()
    for port in PORTS:
        for rule in inbound:
            sources = (_strings(rule, "source_address_prefix")
                       + _strings(rule, "source_address_prefixes"))
            if not (_has_port(rule, port) and _is_wide(sources)):
                continue
            if str(rule.get("access")).lower() == "allow":
                exposed.add(port)
                break
            # Only a rule that denies every source and destination hides the following ones.
            if any(source.strip().lower() in ("*", "internet", "0.0.0.0/0") for source in sources
                   ) and _strings(rule, "destination_address_prefix") == ["*"]:
                break
    return exposed


def _management_ports(item: _Resource) -> Iterator[Signal]:
    inline = item.kind == "azurerm_network_security_group"
    if not inline and item.kind != "azurerm_network_security_rule":
        return
    after = list(_flat(_values(item.after, "security_rule"))) if inline else [item.after]
    before = list(_flat(_values(item.before, "security_rule"))) if inline else [item.before]
    opened = _exposed_ports(after) - _exposed_ports(before)
    if opened:
        names = {22: "SSH", 3389: "RDP"}
        yield Signal("high", "AO-AZURE-101",
                     f"Opens {' and '.join(names[port] for port in sorted(opened))} "
                     "to the internet or to a very wide range.")
    elif any(_is_unknown(item.unknown, f"security_rule.{name}" if inline else name)
             for name in _RULE_FIELDS):
        # A new group without rules also reports them as unknown: Azure returns the list.
        if not (inline and item.new and item.unknown.get("security_rule") is True):
            yield _unclear("AO-AZURE-101", "Whether it opens SSH or RDP to the internet")


def _firewall(item: _Resource) -> Iterator[Signal]:
    """Built-in firewalls of a service: the default action and the allowed addresses."""
    default = azure.DEFAULT_ACTIONS.get(item.kind)
    allowed = azure.ALLOWED_ADDRESSES.get(item.kind)
    if item.new or (default is None and allowed is None) or _closed(item):
        return
    opened = "Its firewall stops blocking by default; other networks could connect."
    if default is not None:
        was = {action.lower() for action in _strings(item.before, default)}
        now = {action.lower() for action in _strings(item.after, default)}
        if was == {"deny"} and now != {"deny"}:
            yield (Signal("high", "AO-AZURE-104", opened)
                   if "allow" in now and not _is_unknown(item.unknown, default)
                   else _unclear("AO-AZURE-104", "Whether its firewall still blocks by default"))
            return
        if "allow" in now:
            return
    if allowed is None:
        return
    before, after = _strings(item.before, allowed), _strings(item.after, allowed)
    if _is_unknown(item.unknown, allowed):
        if before and not _is_wide(before):
            yield _unclear("AO-AZURE-104", "Which addresses its firewall will allow")
    elif _is_wide(after) and not _is_wide(before) and (before or default is not None):
        yield Signal("high", "AO-AZURE-104",
                     "Its firewall allows any address or a very wide range.")
    elif (item.kind in azure.EMPTY_ALLOWS_ALL and before and not after
          and item.after.get("is_virtual_network_filter_enabled") is not True
          and item.after.get("private_cluster_enabled") is not True):
        yield Signal("high", "AO-AZURE-104", "Its list of allowed addresses is removed.")


def _address(value: dict[str, Any], names: tuple[str, str]) -> int | None:
    for name in names:
        if isinstance(text := value.get(name), str):
            try:
                return int(ipaddress.IPv4Address(text.strip()))
            except ValueError:
                return None
    return None


def _database_firewall(item: _Resource) -> Iterator[Signal]:
    if item.kind not in azure.ADDRESS_RANGE_RULES:
        return

    def kind_of(value: dict[str, Any]) -> str | None:
        start = _address(value, ("start_ip_address", "start_ip"))
        end = _address(value, ("end_ip_address", "end_ip"))
        if start is None or end is None:
            return None
        if start == end == 0:
            return "azure"
        return "wide" if end - start >= 2 ** 24 else "narrow"

    if any(_is_unknown(item.unknown, name)
           for name in ("start_ip_address", "start_ip", "end_ip_address", "end_ip")):
        yield _unclear("AO-AZURE-105", "Which addresses it allows")
        return
    now = kind_of(item.after)
    if now == kind_of(item.before):
        return
    if now == "wide":
        yield Signal("high", "AO-AZURE-105",
                     "Opens the service to any address or a very wide range.")
    elif now == "azure" and item.kind in azure.ZERO_ALLOWS_AZURE:
        yield Signal("medium", "AO-AZURE-105",
                     "Opens the service to all of Azure, including other customers.")


def _covers(after: list[str], before: list[str]) -> bool | None:
    """Whether every address of `before` is still in `after`; None if one is not valid."""
    if set(before) <= set(after):
        return True
    old, new = [_network(item) for item in before], [_network(item) for item in after]
    if None in old or None in new:
        return None
    v4 = list(ipaddress.collapse_addresses(
        net for net in new if isinstance(net, ipaddress.IPv4Network)))
    v6 = list(ipaddress.collapse_addresses(
        net for net in new if isinstance(net, ipaddress.IPv6Network)))
    return all(
        any(net.subnet_of(parent) for parent in v4) if isinstance(net, ipaddress.IPv4Network)
        else any(net.subnet_of(parent) for parent in v6)
        for net in old if net is not None)


def _address_space(item: _Resource) -> Iterator[Signal]:
    path = {"azurerm_virtual_network": "address_space",
            "azurerm_subnet": "address_prefixes"}.get(item.kind)
    if path is None or item.new:
        return
    if before := _strings(item.before, path):
        kept = (None if _is_unknown(item.unknown, path)
                else _covers(_strings(item.after, path), before))
        if kept is None:
            yield _unclear("AO-AZURE-109", "Whether it keeps its address ranges")
        elif not kept:
            yield Signal("high", "AO-AZURE-109", "Loses address ranges that it has now.")
    if item.kind == "azurerm_virtual_network" and not _is_unknown(item.unknown, "subnet.name"):
        old = set(_strings(item.before, "subnet.name"))
        if old - set(_strings(item.after, "subnet.name")):
            yield Signal("high", "AO-AZURE-109", "Deletes subnets that are declared inside it.")


# Built-in role identifiers are the same in every Azure tenant.
_GRANTS_ACCESS = frozenset({
    "owner", "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
    "user access administrator", "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9",
    "role based access control administrator", "f58310d9-a9f6-439a-9e8d-f62e7b41a168",
})
_CHANGES_ALL = frozenset({"contributor", "b24988ac-6180-42a0-ab88-20f7382dd24c"})
_ASSIGNMENTS = _kinds("role_assignment pim_active_role_assignment pim_eligible_role_assignment")


def _role_power(value: dict[str, Any]) -> int:
    roles = {text.rsplit("/", 1)[-1].strip().lower() for text in
             _strings(value, "role_definition_name") + _strings(value, "role_definition_id")}
    return 2 if roles & _GRANTS_ACCESS else 1 if roles & _CHANGES_ALL else 0


def _broad_role(item: _Resource) -> Iterator[Signal]:
    if item.kind in _ASSIGNMENTS:
        now = _role_power(item.after)
        if now > _role_power(item.before):
            yield (Signal("high", "AO-AZURE-110",
                          "Grants a role that can give access to others, such as Owner.")
                   if now == 2 else
                   Signal("medium", "AO-AZURE-110",
                          "Grants a role that can change or delete everything in its scope."))
    elif item.kind == "azurerm_role_definition":
        path = "permissions.actions"
        if "*" in _strings(item.after, path) and "*" not in _strings(item.before, path):
            yield Signal("high", "AO-AZURE-110", "Defines a role that allows every action.")


def _identity(item: _Resource) -> Iterator[Signal]:
    if item.new or not item.kind.startswith("azurerm_"):
        return

    def types(value: dict[str, Any]) -> set[str]:
        return {part.strip().lower() for text in _strings(value, "identity.type")
                for part in text.split(",")} - {"none", ""}

    before = types(item.before)
    if not before:
        return
    ids = {text.lower() for text in _strings(item.before, "identity.identity_ids")}
    if before - types(item.after) and not _is_unknown(item.unknown, "identity.type"):
        lost = True
    elif any(_is_unknown(item.unknown, f"identity.{name}") for name in ("type", "identity_ids")):
        yield _unclear("AO-AZURE-112", "Whether it keeps its managed identities")
        return
    else:
        lost = bool(ids - {text.lower() for text in _strings(item.after, "identity.identity_ids")})
    if lost:
        yield Signal("medium", "AO-AZURE-112",
                     "Loses a managed identity; what it accesses with it could stop working.")


_CHECKS = (_management_ports, _settings, _firewall, _database_firewall, _address_space,
           _broad_role, _identity)


def weakened(kind: str, change: dict[str, Any]) -> tuple[Signal, ...]:
    """Signals for one resource that will exist afterwards, without repeating any."""
    after = change.get("after")
    if not kind.startswith("azurerm_") or not isinstance(after, dict):
        return ()
    before, unknown = change.get("before"), change.get("after_unknown")
    item = _Resource(kind, before if isinstance(before, dict) else {}, after,
                     unknown if isinstance(unknown, dict) else {}, not isinstance(before, dict))
    # Several settings can share a sentence, such as two kinds of keys in one resource.
    return tuple(dict.fromkeys(signal for check in _CHECKS for signal in check(item)))
