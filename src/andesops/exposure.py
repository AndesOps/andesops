"""Network rules that open dangerous ports, or that allow everything.

They are evaluated in new resources too, because each one describes an exposure that is
rarely intended. A rule that takes its sources from an IP group cannot be evaluated: the
plan names the group, not its addresses.
"""

import ipaddress
import re
from collections.abc import Iterable, Iterator
from typing import Any

from andesops.evidence import Resource, Signal, flat, is_unknown, strings, unclear, values


def is_wide(prefixes: Iterable[str]) -> bool:
    """Any source, or ranges so wide that they must include public addresses.

    Ranges are joined first, so splitting the internet in two halves does not hide it.
    """
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for prefix in prefixes:
        if prefix.strip().lower() in ("*", "internet", "any"):
            return True
        found = network(prefix)
        if isinstance(found, ipaddress.IPv4Network):
            v4.append(found)
        elif found is not None:
            v6.append(found)
    # Private ranges are at most a /8 in IPv4 and a /7 in IPv6.
    return (any(net.prefixlen < 8 for net in ipaddress.collapse_addresses(v4))
            or any(net.prefixlen < 7 for net in ipaddress.collapse_addresses(v6)))


def network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


def covers(after: list[str], before: list[str]) -> bool | None:
    """Whether every address of `before` is still in `after`; None if one is not valid."""
    if set(before) <= set(after):
        return True
    old, new = [network(item) for item in before], [network(item) for item in after]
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


# Services that attackers look for and that rarely need the whole internet. Web ports are
# not here, and neither is 6443: a public Kubernetes API is common and asks to sign in.
PORTS = {
    22: "SSH", 3389: "RDP", 23: "Telnet", 5900: "VNC", 5985: "WinRM", 5986: "WinRM",
    1433: "SQL Server", 1521: "Oracle", 3306: "MySQL", 5432: "PostgreSQL",
    6379: "Redis", 6380: "Redis", 9042: "Cassandra", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB", 445: "SMB", 2049: "NFS",
    2375: "Docker", 2376: "Docker", 2379: "etcd", 10250: "Kubelet",
}
_RULE_FIELDS = (
    "access", "direction", "protocol", "priority",
    "source_address_prefix", "source_address_prefixes",
    "source_application_security_group_ids",
    "destination_address_prefix", "destination_address_prefixes",
    "destination_application_security_group_ids",
    "destination_port_range", "destination_port_ranges",
)
_UNCLEAR = "Whether it opens a dangerous port to the internet"


def _ranges(texts: Iterable[str]) -> list[tuple[int, int]]:
    result = []
    for text in texts:
        if text.strip() == "*":
            result.append((0, 65535))
        elif limits := re.fullmatch(r"\s*([0-9]{1,5})\s*(?:-\s*([0-9]{1,5})\s*)?", text):
            result.append((int(limits[1]), int(limits[2] or limits[1])))
    return result


def _has_port(rule: dict[str, Any], port: int) -> bool:
    texts = strings(rule, "destination_port_range") + strings(rule, "destination_port_ranges")
    return any(first <= port <= last for first, last in _ranges(texts))


def _exposed_ports(rules: Iterable[object]) -> set[int]:
    """Dangerous ports that the internet can reach, following the priority of the rules."""
    inbound = [rule for rule in rules if isinstance(rule, dict)
               and str(rule.get("direction")).lower() == "inbound"
               and str(rule.get("protocol")).lower() in ("*", "tcp")]
    inbound.sort(key=lambda rule: rule["priority"]
                 if isinstance(rule.get("priority"), int) else 0)
    exposed = set()
    for port in PORTS:
        for rule in inbound:
            sources = (strings(rule, "source_address_prefix")
                       + strings(rule, "source_address_prefixes"))
            if not (_has_port(rule, port) and is_wide(sources)):
                continue
            if str(rule.get("access")).lower() == "allow":
                exposed.add(port)
                break
            # Only a rule that denies every source and destination hides the following ones.
            if any(source.strip().lower() in ("*", "internet", "0.0.0.0/0") for source in sources
                   ) and strings(rule, "destination_address_prefix") == ["*"]:
                break
    return exposed


def _opens(ports: set[int]) -> Signal:
    names = list(dict.fromkeys(name for port, name in PORTS.items() if port in ports))
    if len(names) > 3:
        names = [*names[:2], f"{len(names) - 2} more services"]
    text = " and ".join(filter(None, (", ".join(names[:-1]), names[-1])))
    return Signal("high", "AO-AZURE-101",
                  f"Opens {text} to the internet or to a very wide range.")


def _security_group(item: Resource) -> Iterator[Signal]:
    inline = item.kind == "azurerm_network_security_group"
    if not inline and item.kind != "azurerm_network_security_rule":
        return
    after = list(flat(values(item.after, "security_rule"))) if inline else [item.after]
    before = list(flat(values(item.before, "security_rule"))) if inline else [item.before]
    opened = _exposed_ports(after) - _exposed_ports(before)
    if opened:
        yield _opens(opened)
    elif any(is_unknown(item.unknown, f"security_rule.{name}" if inline else name)
             for name in _RULE_FIELDS):
        # A new group without rules also reports them as unknown: Azure returns the list.
        if not (inline and item.new and item.unknown.get("security_rule") is True):
            yield unclear("AO-AZURE-101", _UNCLEAR)


# Azure Firewall: the blocks of a policy, or the resource itself for classic rules.
NAT, NETWORK, APPLICATION = "nat", "network", "application"
COLLECTIONS = {
    "azurerm_firewall_policy_rule_collection_group": {
        "nat_rule_collection": NAT, "network_rule_collection": NETWORK,
        "application_rule_collection": APPLICATION},
    "azurerm_firewall_nat_rule_collection": {"": NAT},
    "azurerm_firewall_network_rule_collection": {"": NETWORK},
    "azurerm_firewall_application_rule_collection": {"": APPLICATION},
}
_SITES = ("destination_fqdns", "target_fqdns", "destination_urls")
_FIELDS = {
    NAT: ("source_addresses", "destination_ports", "translated_port"),
    NETWORK: ("source_addresses", "destination_addresses", "destination_ports", "protocols"),
    APPLICATION: ("source_addresses", *_SITES),
}


def _rules(value: dict[str, Any], block: str, action: str) -> Iterator[dict[str, Any]]:
    for collection in flat(values(value, block)) if block else [value]:
        if isinstance(collection, dict) and str(collection.get("action")).lower() == action:
            for rule in flat(values(collection, "rule")):
                if isinstance(rule, dict) and is_wide(strings(rule, "source_addresses")):
                    yield rule


def _published(value: dict[str, Any], block: str) -> set[int]:
    """Ports that the firewall forwards from the internet, outside or inside the network."""
    ports = set()
    for rule in _rules(value, block, "dnat"):
        if not {name.lower() for name in strings(rule, "protocols")} & {"tcp", "any"}:
            continue
        texts = strings(rule, "destination_ports")
        texts += [str(port) for port in values(rule, "translated_port")
                  if isinstance(port, int | str)]
        ports |= {port for port in PORTS
                  if any(first <= port <= last for first, last in _ranges(texts))}
    return ports


def _allows_all(value: dict[str, Any], block: str) -> bool:
    return any(
        is_wide(strings(rule, "destination_addresses"))
        and any(first <= 1 and last == 65535
                for first, last in _ranges(strings(rule, "destination_ports")))
        and {name.lower() for name in strings(rule, "protocols")} & {"tcp", "any"}
        for rule in _rules(value, block, "allow"))


def _allows_sites(value: dict[str, Any], block: str) -> bool:
    return any("*" in strings(rule, name)
               for rule in _rules(value, block, "allow") for name in _SITES)


def _azure_firewall(item: Resource) -> Iterator[Signal]:
    for block, kind in COLLECTIONS.get(item.kind, {}).items():
        if kind == NAT:
            if opened := _published(item.after, block) - _published(item.before, block):
                yield _opens(opened)
                continue
        elif kind == NETWORK:
            if _allows_all(item.after, block):
                if not _allows_all(item.before, block):
                    yield Signal("high", "AO-AZURE-121",
                                 "Its firewall allows any traffic between any addresses.")
                continue
        elif _allows_sites(item.after, block):
            if not _allows_sites(item.before, block):
                yield Signal("medium", "AO-AZURE-121",
                             "Its firewall lets any source reach any website.")
            continue
        path = f"{block}.rule" if block else "rule"
        if any(is_unknown(item.unknown, f"{path}.{name}") for name in _FIELDS[kind]):
            yield (unclear("AO-AZURE-101", _UNCLEAR) if kind == NAT else
                   unclear("AO-AZURE-121", "Whether its firewall allows everything"))


def signals(item: Resource) -> Iterator[Signal]:
    yield from _security_group(item)
    yield from _azure_firewall(item)
