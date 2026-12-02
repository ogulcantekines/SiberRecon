"""Target parsing: IP addresses, hostnames and CIDR networks to concrete hosts."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable

from siberrecon.models import Target

#: Upper bound on hosts per run, so a typo such as /8 instead of /24 fails fast.
MAX_HOSTS = 4096


class TargetError(ValueError):
    """Raised when a target cannot be parsed or resolved."""


def parse_targets(specs: Iterable[str], *, max_hosts: int = MAX_HOSTS) -> list[Target]:
    """Expand target specifications into a de-duplicated, ordered list of hosts.

    Each spec may hold several comma-separated entries. An entry is an IPv4 or
    IPv6 address, a hostname, or a CIDR network such as ``192.168.1.0/24``.
    """
    targets: dict[str, Target] = {}  # keyed by address; dicts keep insertion order
    for spec in specs:
        for raw in spec.split(","):
            entry = raw.strip()
            if not entry:
                continue
            for target in _expand(entry, max_hosts):
                targets.setdefault(target.address, target)
            if len(targets) > max_hosts:
                raise TargetError(f"too many hosts ({len(targets):,}); the limit is {max_hosts:,}")
    if not targets:
        raise TargetError("no targets given")
    return list(targets.values())


def resolve(hostname: str) -> str:
    """Resolve *hostname* to a single IP address, preferring IPv4."""
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as exc:
        reason = getattr(exc, "strerror", None) or str(exc)
        raise TargetError(f"cannot resolve {hostname!r}: {reason}") from None
    for family in (socket.AF_INET, socket.AF_INET6):
        for info_family, _, _, _, sockaddr in infos:
            if info_family == family:
                return str(sockaddr[0])
    raise TargetError(f"no IPv4 or IPv6 address found for {hostname!r}")


def _expand(entry: str, max_hosts: int) -> list[Target]:
    if "/" in entry:
        return _expand_network(entry, max_hosts)
    literal = entry[1:-1] if entry.startswith("[") and entry.endswith("]") else entry
    try:
        address = ipaddress.ip_address(literal)
    except ValueError:
        return [Target(host=entry, address=resolve(entry))]
    return [Target(host=str(address), address=str(address))]


def _expand_network(entry: str, max_hosts: int) -> list[Target]:
    try:
        network = ipaddress.ip_network(entry, strict=False)
    except ValueError as exc:
        raise TargetError(f"invalid network {entry!r}: {exc}") from None
    # Check the size before expanding: an IPv6 /64 holds 2**64 addresses.
    if network.num_addresses > max_hosts + 2:
        raise TargetError(
            f"network {entry} spans {network.num_addresses:,} addresses; "
            f"the limit is {max_hosts:,} hosts"
        )
    # /31, /32 (and IPv6 /127, /128) have no network/broadcast addresses to skip.
    addresses = list(network) if network.num_addresses <= 2 else list(network.hosts())
    return [Target(host=str(ip), address=str(ip)) for ip in addresses]
