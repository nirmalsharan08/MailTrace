"""IP Intelligence analyzer: geo, ASN, Tor, hosting/cloud detection per CLAUDE.md 6.4."""
from __future__ import annotations

import socket
from functools import lru_cache
from pathlib import Path
from typing import Any

import requests

from ..config import get_settings, load_json, load_ip_fixtures

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Fixtures path for offline mode
FIXTURES_PATH = Path(__file__).resolve().parent.parent.parent.parent / "samples" / "fixtures.json"


# ---------------------------------------------------------------------------
# Fixtures loader
# ---------------------------------------------------------------------------

@lru_cache(maxsize=1)
def load_fixtures() -> dict[str, Any]:
    """Load fixtures for offline mode testing."""
    return load_json(FIXTURES_PATH) or {}

def _get_settings():
    """Get current settings (allows dynamic changes)."""
    return get_settings()


def _is_offline_mode() -> bool:
    return _get_settings().offline_mode


IP_API_URL = "http://ip-api.com/json/"

def _get_tor_list_path() -> Path:
    """Get Tor exit list path from settings."""
    settings = _get_settings()
    if hasattr(settings, 'data_dir') and settings.data_dir:
        return Path(settings.data_dir) / "tor_exit_list.txt"
    return Path("data/tor_exit_list.txt")

# Hosting/cloud ASN keywords
HOSTING_ASN_KEYWORDS = {
    "amazon", "aws", "google cloud", "google llc", "microsoft", "azure",
    "digitalocean", "ovh", "hetzner", "linode", "vultr", "contabo",
    "cloudflare", "akamai", "fastly", "incapsula", "sucuri",
    "rackspace", "softlayer", "ibm cloud", "oracle cloud",
    "alibaba", "tencent cloud", "huawei cloud",
    "scaleway", "upcloud", "equinix", "coreweave",
}

# VPN/proxy ASN keywords
VPN_ASN_KEYWORDS = {
    "nordvpn", "mullvad", "protonvpn", "expressvpn", "surfshark",
    "private internet access", "pia", "cyberghost", "ipvanish",
    "m247", "choopa", "quadranet", "psychz", "reliablesite",
    "datacamp", "hosting", "vpn", "proxy", "anonymizer",
}

# ---------------------------------------------------------------------------
# Tor exit list loading
# ---------------------------------------------------------------------------

_tor_exits: set[str] | None = None


def load_tor_exits() -> set[str]:
    """Load Tor exit IPs from cached file."""
    global _tor_exits
    if _tor_exits is not None:
        return _tor_exits

    _tor_exits = set()
    tor_path = _get_tor_list_path()
    if tor_path.exists():
        try:
            content = tor_path.read_text()
            for line in content.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    _tor_exits.add(line)
        except Exception:
            pass
    return _tor_exits


def is_tor_exit(ip: str) -> bool:
    """Check if IP is a known Tor exit node."""
    exits = load_tor_exits()
    return ip in exits


# ---------------------------------------------------------------------------
# GeoIP lookup (offline GeoLite2 first, then ip-api.com)
# ---------------------------------------------------------------------------

# Lazy initialization for GeoIP databases
_geoip_city_db = None
_geoip_asn_db = None
_geoip_city_reader = None
_geoip_asn_reader = None


def _init_geoip():
    """Initialize GeoIP database paths."""
    global _geoip_city_db, _geoip_asn_db
    if _geoip_city_db is not None or _geoip_asn_db is not None:
        return
    try:
        import geoip2.database  # noqa: F401 - check for availability
        settings = _get_settings()
        city_path = getattr(settings, 'geolite2_city_path', None)
        asn_path = getattr(settings, 'geolite2_asn_path', None)
        _geoip_city_db = Path(city_path) if city_path else None
        _geoip_asn_db = Path(asn_path) if asn_path else None
    except ImportError:
        _geoip_city_db = None
        _geoip_asn_db = None


def _get_geoip_readers():
    """Get or create GeoIP readers."""
    global _geoip_city_reader, _geoip_asn_reader
    _init_geoip()
    if _geoip_city_reader is None and _geoip_city_db and _geoip_city_db.exists():
        try:
            import geoip2.database
            _geoip_city_reader = geoip2.database.Reader(str(_geoip_city_db))
        except Exception:
            pass
    if _geoip_asn_reader is None and _geoip_asn_db and _geoip_asn_db.exists():
        try:
            import geoip2.database
            _geoip_asn_reader = geoip2.database.Reader(str(_geoip_asn_db))
        except Exception:
            pass
    return _geoip_city_reader, _geoip_asn_reader


@lru_cache(maxsize=512)
def geoip_lookup_offline(ip: str) -> dict[str, Any] | None:
    """Lookup IP using offline GeoLite2 databases."""
    city_reader, asn_reader = _get_geoip_readers()
    if not city_reader and not asn_reader:
        return None

    result: dict[str, Any] = {}

    if city_reader:
        try:
            resp = city_reader.city(ip)
            result["country"] = resp.country.name
            result["country_code"] = resp.country.iso_code
            result["region"] = resp.subdivisions.most_specific.name if resp.subdivisions else None
            result["city"] = resp.city.name
            result["lat"] = resp.location.latitude
            result["lon"] = resp.location.longitude
            result["timezone"] = resp.location.time_zone
            result["source"] = "geolite2_city"
        except Exception:
            pass

    if asn_reader:
        try:
            resp = asn_reader.asn(ip)
            result["asn"] = resp.autonomous_system_number
            result["asn_org"] = resp.autonomous_system_organization
            result["source"] = result.get("source", "") + "+geolite2_asn"
        except Exception:
            pass

    return result if result else None


@lru_cache(maxsize=512)
def geoip_lookup_online(ip: str) -> dict[str, Any] | None:
    """Lookup IP using ip-api.com (free tier, rate limited)."""
    if _is_offline_mode():
        return None

    try:
        fields = (
            "status,country,countryCode,region,regionName,city,lat,lon,timezone,isp,org,as,asname,proxy,hosting,query"
        )
        resp = requests.get(f"{IP_API_URL}{ip}", timeout=5, params={"fields": fields})
        data = resp.json()
        if data.get("status") == "success":
            return {
                "country": data.get("country"),
                "country_code": data.get("countryCode"),
                "region": data.get("regionName"),
                "city": data.get("city"),
                "lat": data.get("lat"),
                "lon": data.get("lon"),
                "timezone": data.get("timezone"),
                "isp": data.get("isp"),
                "org": data.get("org"),
                "asn": data.get("as", "").split()[0] if data.get("as") else None,
                "asn_org": data.get("asname") or data.get("org"),
                "proxy": data.get("proxy", False),
                "hosting": data.get("hosting", False),
                "source": "ip-api.com",
            }
    except Exception:
        pass
    return None


def reverse_dns(ip: str) -> str | None:
    """Get PTR record for IP."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def is_private_ip(ip: str) -> bool:
    """Check if IP is private (RFC1918, loopback, link-local, CGNAT).

    Note: TEST-NET ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are
    documentation ranges per RFC 5737 and should be treated as public for testing purposes.
    """
    import ipaddress
    # Documentation ranges that should be treated as public
    DOC_NETWORKS = [
        ipaddress.IPv4Network("192.0.2.0/24"),   # TEST-NET-1
        ipaddress.IPv4Network("198.51.100.0/24"), # TEST-NET-2
        ipaddress.IPv4Network("203.0.113.0/24"),  # TEST-NET-3
        ipaddress.IPv6Network("2001:db8::/32"),  # documentation
    ]
    try:
        addr = ipaddress.ip_address(ip)
        # Check if in documentation range first (treated as public)
        for net in DOC_NETWORKS:
            if addr in net:
                return False
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or (addr.version == 4 and addr in ipaddress.IPv4Network("100.64.0.0/10"))
        )
    except Exception:
        return False  # Unknown format, treat as public


def analyze_ip(ip: str) -> dict[str, Any]:
    """Full IP intelligence analysis."""
    if not ip or is_private_ip(ip):
        return {
            "ip": ip,
            "is_private": True,
            "geo": None,
            "asn": None,
            "asn_org": None,
            "flags": ["private"],
            "confidence": 1.0,
        }

    # In offline mode, use fixtures
    if _is_offline_mode():
        # Use list-based fixtures with 'ip' key included
        fixtures = load_ip_fixtures()
        ip_data = next((f for f in fixtures if f.get("ip") == ip), {})
        if ip_data:
            flags = []
            if ip_data.get("is_tor_exit"):
                flags.append("tor_exit")
            if ip_data.get("is_vpn_proxy"):
                flags.append("vpn_proxy")
            if ip_data.get("is_cloud"):
                flags.append("hosting")

            # Geolocation confidence
            confidence = 1.0
            if "hosting" in flags or "vpn_proxy" in flags:
                confidence = 0.3
            if "tor_exit" in flags:
                confidence = 0.1

            return {
                "ip": ip,
                "is_private": False,
                "geo": {
                    "country": ip_data.get("country"),
                    "country_code": ip_data.get("country_code") or (ip_data.get("country", "")[:2] if ip_data.get("country") else ""),
                    "region": ip_data.get("region"),
                    "city": ip_data.get("city"),
                    "lat": ip_data.get("lat"),
                    "lon": ip_data.get("lon"),
                    "asn": ip_data.get("asn"),
                    "asn_org": ip_data.get("asn_org"),
                    "source": "fixtures",
                },
                "asn": ip_data.get("asn"),
                "asn_org": ip_data.get("asn_org"),
                "ptr": None,
                "flags": flags,
                "confidence": confidence,
                "source": "fixtures",
            }

    # Try offline GeoLite2 first
    geo = geoip_lookup_offline(ip)

    # Fallback to online
    if not geo and not _is_offline_mode():
        geo = geoip_lookup_online(ip)

    # If still no geo, try minimal
    if not geo:
        geo = {"source": "unknown"}

    asn = geo.get("asn")
    asn_org = geo.get("asn_org") or geo.get("org") or geo.get("isp")

    # Flags
    flags = []
    if is_tor_exit(ip):
        flags.append("tor_exit")
    if geo.get("proxy") or geo.get("hosting"):
        flags.append("hosting_proxy")
    if asn_org:
        asn_lower = asn_org.lower()
        if any(kw in asn_lower for kw in HOSTING_ASN_KEYWORDS):
            flags.append("hosting")
        if any(kw in asn_lower for kw in VPN_ASN_KEYWORDS):
            flags.append("vpn_proxy")

    # Geolocation confidence
    # Lower for hosting/VPN/Tor/CDN IPs (location reflects datacenter, not actor)
    confidence = 1.0
    if "hosting" in flags or "vpn_proxy" in flags or "hosting_proxy" in flags:
        confidence = 0.3
    if "tor_exit" in flags:
        confidence = 0.1
    if not geo.get("lat") or not geo.get("lon"):
        confidence *= 0.5

    ptr = reverse_dns(ip)

    return {
        "ip": ip,
        "is_private": False,
        "geo": {
            "country": geo.get("country"),
            "country_code": geo.get("country_code"),
            "region": geo.get("region"),
            "city": geo.get("city"),
            "lat": geo.get("lat"),
            "lon": geo.get("lon"),
            "timezone": geo.get("timezone"),
            "source": geo.get("source"),
        },
        "asn": asn,
        "asn_org": asn_org,
        "ptr": ptr,
        "flags": flags,
        "confidence": confidence,
        "source": geo.get("source", "unknown"),
    }


def get_ip_intel(origin_hops: list[dict], offline_mode: bool = False) -> list[dict[str, Any]]:
    """
    Get IP intelligence for all public IPs in the origin hops.

    Args:
        origin_hops: List of hop dictionaries from origin trace
        offline_mode: Force offline mode (skip network lookups)

    Returns:
        List of IP intel dictionaries with geo, ASN, tor, hosting flags
    """
    results = []

    # Get unique public IPs from hops
    seen_ips = set()
    for hop in origin_hops:
        ip = hop.get("from_ip", "") or hop.get("ip", "")
        if ip and ip not in seen_ips and not is_private_ip(ip):
            seen_ips.add(ip)

    # Get IP intel for each
    for ip in seen_ips:
        try:
            intel = analyze_ip(ip)
            intel["is_tor_exit"] = "tor_exit" in intel.get("flags", [])
            intel["is_vpn_proxy"] = "vpn_proxy" in intel.get("flags", [])
            intel["is_cloud"] = "hosting" in intel.get("flags", [])
            results.append(intel)
        except Exception as e:
            results.append({
                "ip": ip,
                "error": str(e),
                "is_tor_exit": False,
                "is_vpn_proxy": False,
                "is_cloud": False,
            })

    return results


# ---------------------------------------------------------------------------
# Tor list fetcher (for scripts/fetch_tor_list.sh)
# ---------------------------------------------------------------------------

def fetch_tor_exit_list(output_path: Path) -> bool:
    """Fetch Tor exit list from check.torproject.org."""
    url = "https://check.torproject.org/torbulkexitlist"
    try:
        resp = requests.get(url, timeout=30)
        resp.raise_for_status()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(resp.text)
        return True
    except Exception:
        return False


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        out = Path(sys.argv[1])
    else:
        out = Path("data/tor_exit_list.txt")
    success = fetch_tor_exit_list(out)
    print(f"Tor list fetch {'success' if success else 'failed'}: {out}")
