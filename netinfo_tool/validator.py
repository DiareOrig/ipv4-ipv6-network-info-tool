"""IPv4/IPv6 address validation, classification, and CIDR subnet calculation.

Uses Python's built-in ``ipaddress`` module so structural analysis works
completely offline and validates user input before calling external REST APIs.
"""

from dataclasses import dataclass, asdict
import ipaddress
from typing import Dict, Any


@dataclass
class IPAnalysis:
    """Structured local metadata derived purely from an IPv4 or IPv6 address."""

    address: str
    version: int
    scope: str
    is_global: bool
    is_private: bool
    is_loopback: bool
    is_multicast: bool
    is_reserved: bool
    compressed: str
    exploded: str
    reverse_pointer: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CIDRAnalysis:
    """Structured breakdown of an IPv4 or IPv6 CIDR network block."""

    network: str
    version: int
    network_address: str
    broadcast_address: str
    netmask: str
    hostmask: str
    prefix_length: int
    total_addresses: int
    usable_hosts: int
    first_usable: str
    last_usable: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def validate_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse and validate an IPv4 or IPv6 address string.

    Raises:
        ValueError: If ``ip_str`` is empty or not a valid IPv4/IPv6 address.
    """
    cleaned = (ip_str or "").strip()
    if not cleaned:
        raise ValueError("IP address cannot be empty.")
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4/IPv6 address: '{cleaned}'") from exc


def analyze_ip(ip_str: str) -> IPAnalysis:
    """Return detailed structural properties of an IPv4 or IPv6 address."""
    ip_obj = validate_ip(ip_str)

    if ip_obj.is_loopback:
        scope = "Loopback"
    elif ip_obj.is_multicast:
        scope = "Multicast"
    elif ip_obj.is_link_local:
        scope = "Link-Local"
    elif ip_obj.is_private:
        scope = "Private (RFC 1918 / ULA)"
    elif ip_obj.is_global:
        scope = "Public / Global"
    else:
        scope = "Reserved / Special"

    return IPAnalysis(
        address=str(ip_obj),
        version=ip_obj.version,
        scope=scope,
        is_global=ip_obj.is_global,
        is_private=ip_obj.is_private,
        is_loopback=ip_obj.is_loopback,
        is_multicast=ip_obj.is_multicast,
        is_reserved=ip_obj.is_reserved,
        compressed=ip_obj.compressed,
        exploded=ip_obj.exploded,
        reverse_pointer=ip_obj.reverse_pointer,
    )


def analyze_cidr(cidr_str: str) -> CIDRAnalysis:
    """Analyze an IPv4 or IPv6 CIDR block (e.g., '192.168.10.0/24' or '2001:db8::/64').

    Uses ``strict=False`` so passing a host IP with prefix (e.g. '10.0.0.5/24')
    automatically normalizes to its parent network.
    """
    cleaned = (cidr_str or "").strip()
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid CIDR network: '{cleaned}'") from exc

    total = net.num_addresses
    if net.version == 4:
        if net.prefixlen <= 30:
            usable = total - 2
            first_usable = str(net.network_address + 1)
            last_usable = str(net.broadcast_address - 1)
        elif net.prefixlen == 31:
            # RFC 3021 point-to-point links
            usable = 2
            first_usable = str(net.network_address)
            last_usable = str(net.broadcast_address)
        else:
            usable = 1
            first_usable = str(net.network_address)
            last_usable = str(net.network_address)
        broadcast = str(net.broadcast_address)
    else:
        usable = total
        first_usable = str(net.network_address)
        last_usable = str(net.broadcast_address)
        broadcast = "N/A (IPv6 uses multicast)"

    return CIDRAnalysis(
        network=str(net),
        version=net.version,
        network_address=str(net.network_address),
        broadcast_address=broadcast,
        netmask=str(net.netmask),
        hostmask=str(net.hostmask),
        prefix_length=net.prefixlen,
        total_addresses=total,
        usable_hosts=usable,
        first_usable=first_usable,
        last_usable=last_usable,
    )
