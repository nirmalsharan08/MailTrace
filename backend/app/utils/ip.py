"""IP address classification utilities."""
from __future__ import annotations

import ipaddress

PRIVATE_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("fc00::/7"),
)

# RFC 5737 / RFC 3849 documentation ranges treated as public for offline/demo samples.
DOC_NETWORKS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv6Network("2001:db8::/32"),
)


def is_private_ip(ip: str) -> bool:
    """Return True if *ip* is RFC1918/loopback/link-local/CGNAT/ULA.

    Documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
    2001:db8::/32) are treated as public so offline demos and tests work.
    """
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip.strip())
        if any(addr in net for net in DOC_NETWORKS):
            return False
        return any(addr in net for net in PRIVATE_NETWORKS)
    except ValueError:
        return False
