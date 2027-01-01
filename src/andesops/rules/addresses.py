"""Ranges of addresses, shared by the rules of every provider."""

import ipaddress
from collections.abc import Iterable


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
