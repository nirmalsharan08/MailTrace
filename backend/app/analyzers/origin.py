"""Origin trace analyzer: reconstruct Received chain, find earliest reliable hop per CLAUDE.md 6.3."""
from __future__ import annotations

import ipaddress
import re
from email.utils import parsedate_to_datetime
from typing import Any

import tldextract

from ..config import get_settings
from ..schemas import ParsedEmail


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def get_organizational_domain(domain: str) -> str:
    """Extract organizational domain using tldextract."""
    if not domain:
        return ""
    ext = tldextract.extract(domain)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return domain.lower()


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Trusted relay domains - config via TRUSTED_RELAYS
TRUSTED_RELAY_KEYWORDS = {
    "google.com", "gmail.com", "outlook.com", "hotmail.com", "yahoo.com",
    "microsoft.com", "office365.com", "amazonses.com", "sendgrid.net",
    "mailgun.org", "mailchimp.com", "postmarkapp.com",
}

# RFC1918 + CGNAT + loopback + link-local
PRIVATE_NETWORKS = [
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("fc00::/7"),
]


def is_private_ip(ip: str) -> bool:
    """Check if IP is private (RFC1918, loopback, link-local, CGNAT)."""
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in PRIVATE_NETWORKS)
    except Exception:
        return False


def is_trusted_relay(host: str) -> bool:
    """Check if host matches trusted relay patterns."""
    if not host:
        return False
    host_lower = host.lower()
    # Exact match or subdomain match
    for trusted in TRUSTED_RELAY_KEYWORDS:
        if host_lower == trusted or host_lower.endswith("." + trusted):
            return True
    return False


def extract_ip_from_brackets(text: str) -> str | None:
    """Extract IP from [IP] or [IPv6:...] format."""
    m = re.search(r"\[(?:IPv6:)?([0-9a-fA-F:.]+)\]", text)
    if m:
        return m.group(1)
    return None


def parse_received_header_full(value: str) -> dict[str, Any]:
    """Parse a Received header into detailed components."""
    result: dict[str, Any] = {"raw": value}

    # Pattern: from <helo> (<rdns> [ip]) by <host> with <proto> ; <timestamp>
    # Also handle: from <helo> [ip] by <host> ...
    from_pattern = re.compile(
        r"from\s+(\S+)"
        r"(?:\s+\(([^)]*)\))?"  # (rdns [ip]) or just (rdns)
        r"(?:\s+\[([0-9a-fA-F:.]+)\])?",  # [ip] without parens
        re.IGNORECASE,
    )
    m = from_pattern.search(value)
    if m:
        result["from_host"] = m.group(1).strip()
        result["from_rdns"] = m.group(2).strip() if m.group(2) else ""
        result["from_ip"] = m.group(3) or ""
        # If no IP in group 3, try extracting from rdns
        if not result["from_ip"] and result["from_rdns"]:
            result["from_ip"] = extract_ip_from_brackets(result["from_rdns"]) or ""

    # By host
    by_match = re.search(r"by\s+(\S+)", value, re.IGNORECASE)
    if by_match:
        result["by_host"] = by_match.group(1).strip()

    # With protocol
    with_match = re.search(r"with\s+(\S+?)(?:\s*;|\s*$)", value, re.IGNORECASE)
    if with_match:
        result["protocol"] = with_match.group(1).strip().rstrip(";")

    # Timestamp (after semicolon)
    ts_match = re.search(r";\s*(.+)$", value)
    if ts_match:
        date_str = ts_match.group(1).strip()
        result["timestamp_str"] = date_str
        try:
            result["timestamp"] = parsedate_to_datetime(date_str)
        except Exception:
            result["timestamp"] = None

    return result


def check_helo_rdns_match(parsed: dict[str, Any]) -> bool:
    """Check if HELO matches rDNS or IP."""
    from_host = parsed.get("from_host", "").lower()
    from_rdns = parsed.get("from_rdns", "").lower()
    from_ip = parsed.get("from_ip", "")

    if not from_host:
        return False

    # If HELO is an IP literal (e.g., [192.0.2.1] or [IPv6:2001:db8::1]), that's suspicious
    if re.match(r"^\[(?:IPv6:)?[0-9a-fA-F:.]+}\]?$", from_host, re.IGNORECASE):
        return False
    # Also check for bare IPv4/IPv6 (without brackets)
    if re.match(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$", from_host):
        return False
    if re.match(r"^[0-9a-fA-F:]+$", from_host) and ":" in from_host:
        return False

    # Check if rDNS matches HELO
    if from_rdns:
        # Extract hostname from rDNS (before [ip])
        rdns_host = re.sub(r"\s*\[.*\]$", "", from_rdns).strip().lower()
        if rdns_host == from_host:
            return True
        # Check if one is subdomain of other
        if rdns_host.endswith("." + from_host) or from_host.endswith("." + rdns_host):
            return True

    # Also check if from_host is a subdomain of the organizational domain of rDNS
    if from_rdns:
        rdns_host = re.sub(r"\s*\[.*\]$", "", from_rdns).strip().lower()
        # Get organizational domains
        from_org = get_organizational_domain(from_host)
        rdns_org = get_organizational_domain(rdns_host)
        if from_org and rdns_org and from_org == rdns_org:
            return True

    # Could do reverse DNS lookup on IP here if needed
    return False


def analyze_origin(email: ParsedEmail) -> dict[str, Any]:
    """
    Reconstruct Received chain and find earliest reliable sending hop.
    Returns dict with hops, origin_hop, verified_region, claimed_region, trace_confidence.
    """
    # Parse all Received headers (newest first in email.received)
    parsed_hops = [parse_received_header_full(rcv) for rcv in email.received]

    # Reverse to get chronological order (oldest first)
    parsed_hops.reverse()

    # Analyze each hop
    for i, hop in enumerate(parsed_hops):
        ip = hop.get("from_ip", "")
        hop["index"] = i
        hop["is_private"] = is_private_ip(ip) if ip else True
        hop["is_trusted"] = is_trusted_relay(hop.get("by_host", ""))
        hop["helo_rdns_match"] = check_helo_rdns_match(hop)
        # Suspicious if:
        # 1. Public IP with no helo/rdns match (forged rDNS)
        # 2. Public IP with by_host not trusted AND helo is not a known trusted relay
        # Note: helo_rdns_match only checks hostname match, not whether the hostname is legitimate
        hop["suspicious"] = bool(
            not hop["is_private"]
            and ip
            and (
                not hop["helo_rdns_match"]
                or (
                    not hop["is_trusted"]
                    and hop.get("from_host")
                    and not is_trusted_relay(hop.get("from_host", ""))
                )
            )
        )

    # Determine verified vs claimed region
    # Walk from newest (last in chronological = last in parsed_hops) backwards
    # Trust each "from" claim while the "by" host is trusted or verified
    verified_hops = []
    claimed_hops = []
    verified = True

    for i in range(len(parsed_hops) - 1, -1, -1):  # newest to oldest
        hop = parsed_hops[i]
        by_host = hop.get("by_host", "")

        if verified:
            # This hop's "by" is trusted - we can trust its "from" claim
            verified_hops.insert(0, hop)  # prepend to maintain chronological order
            # Next hop's verification depends on this hop's "by" being trustworthy
            if not (hop.get("is_trusted") or hop.get("helo_rdns_match")):
                verified = False
        else:
            # No longer verified - this and earlier are claimed
            claimed_hops.insert(0, hop)

    # The origin hop is the first (oldest) in verified_hops, or first in claimed_hops if none verified
    if verified_hops:
        origin_hop = verified_hops[0]
        origin_type = "verified"
    elif claimed_hops:
        origin_hop = claimed_hops[0]
        origin_type = "claimed"
    else:
        origin_hop = None
        origin_type = "unknown"

    # Calculate trace confidence
    trace_confidence = calculate_trace_confidence(verified_hops, claimed_hops, parsed_hops)

    # Also check X-Originating-IP and similar headers (unverified)
    x_originating = email.x_originating_ip
    x_sender = email.x_sender_ip
    unverified_headers = {}
    if x_originating:
        unverified_headers["X-Originating-IP"] = x_originating
    if x_sender:
        unverified_headers["X-Sender-IP"] = x_sender

    return {
        "hops": parsed_hops,
        "verified_hops": verified_hops,
        "claimed_hops": claimed_hops,
        "origin_hop": origin_hop,
        "origin_type": origin_type,
        "trace_confidence": trace_confidence,
        "unverified_headers": unverified_headers,
        "total_hops": len(parsed_hops),
    }


def calculate_trace_confidence(
    verified_hops: list[dict], claimed_hops: list[dict], all_hops: list[dict]
) -> float:
    """Calculate confidence score 0-1 based on verification status."""
    if not all_hops:
        return 0.0

    base = 0.0
    total = len(all_hops)

    # Each verified hop adds confidence
    for hop in verified_hops:
        if hop.get("is_trusted"):
            base += 0.25
        elif hop.get("helo_rdns_match"):
            base += 0.15
        else:
            base += 0.1

    # Each claimed hop reduces confidence
    for hop in claimed_hops:
        base -= 0.15

    # Penalize suspicious hops
    for hop in all_hops:
        if hop.get("suspicious"):
            base -= 0.1

    # Penalize if only private IPs in verified region
    verified_public = any(not h.get("is_private") for h in verified_hops)
    if not verified_public:
        base -= 0.2

    return max(0.0, min(1.0, base))


def get_origin_summary(analysis: dict[str, Any]) -> dict[str, Any]:
    """Extract a clean summary for the UI."""
    origin = analysis.get("origin_hop")
    if not origin:
        return {
            "ip": None,
            "host": None,
            "country": None,
            "asn": None,
            "type": "unknown",
            "confidence": analysis.get("trace_confidence", 0),
        }

    return {
        "ip": origin.get("from_ip"),
        "host": origin.get("from_host") or origin.get("from_rdns"),
        "rdns": origin.get("from_rdns"),
        "type": analysis.get("origin_type"),
        "confidence": analysis.get("trace_confidence", 0),
        "timestamp": origin.get("timestamp_str"),
        "verified_region_count": len(analysis.get("verified_hops", [])),
        "claimed_region_count": len(analysis.get("claimed_hops", [])),
    }