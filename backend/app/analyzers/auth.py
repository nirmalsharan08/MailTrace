"""Authentication analyzer: SPF, DKIM, DMARC per CLAUDE.md section 6.2."""
from __future__ import annotations

import re
import socket
from functools import lru_cache
from typing import Any

import dkim
import dns.exception
import dns.resolver
import spf
import tldextract

from ..config import get_settings
from ..schemas import AuthResult, ParsedEmail, Severity

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def _get_settings():
    """Get current settings (allows dynamic changes)."""
    return get_settings()


def _get_dns_timeout() -> int:
    return _get_settings().dns_timeout


def _is_offline_mode() -> bool:
    return _get_settings().offline_mode


# Use function calls instead of module-level constants
# _get_dns_timeout() = _get_dns_timeout()
# _is_offline_mode() = _is_offline_mode()


# ---------------------------------------------------------------------------
# DNS helpers with caching and timeout
# ---------------------------------------------------------------------------

_resolver = dns.resolver.Resolver()
_resolver.timeout = _get_dns_timeout()
_resolver.lifetime = _get_dns_timeout()


@lru_cache(maxsize=256)
def dns_txt_cached(domain: str) -> list[str]:
    """Fetch TXT records with caching. Returns list of strings."""
    if _is_offline_mode():
        return []
    try:
        answers = _resolver.resolve(domain, "TXT")
        return [rdata.to_text().strip('"') for rdata in answers]
    except (dns.exception.DNSException, socket.timeout, Exception):
        return []


@lru_cache(maxsize=256)
def dns_spf_cached(domain: str) -> str:
    """Fetch SPF record (TXT starting with v=spf1)."""
    for txt in dns_txt_cached(domain):
        if txt.lower().startswith("v=spf1"):
            return txt
    return ""


def get_organizational_domain(domain: str) -> str:
    """Extract organizational domain using tldextract."""
    if not domain:
        return ""
    ext = tldextract.extract(domain)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return domain.lower()


def domains_align(d1: str, d2: str, mode: str = "relaxed") -> bool:
    """Check domain alignment per DMARC (relaxed or strict)."""
    if not d1 or not d2:
        return False
    if mode == "strict":
        return d1.lower() == d2.lower()
    return get_organizational_domain(d1) == get_organizational_domain(d2)


# ---------------------------------------------------------------------------
# Authentication-Results header parsing
# ---------------------------------------------------------------------------

def parse_auth_results_header(header: str) -> dict[str, Any]:
    """Parse Authentication-Results header into structured data."""
    if not header:
        return {}

    result: dict[str, Any] = {"methods": {}, "authserv_id": ""}

    # Extract authserv-id: format is typically "authserv-id; method=result" or "host; method=result"
    # First try explicit authserv-id=, then fallback to first token before semicolon
    m = re.search(r'authserv-id\s*=\s*([^;]+)', header, re.IGNORECASE)
    if m:
        result["authserv_id"] = m.group(1).strip()
    else:
        # Fallback: first token before semicolon is the authserv-id
        parts = header.split(";", 1)
        if parts:
            result["authserv_id"] = parts[0].strip()

    # Parse each method: spf=pass, dkim=fail, dmarc=pass etc.
    for method in ("spf", "dkim", "dmarc"):
        pattern = rf'{method}\s*=\s*([^;\s]+)'
        m = re.search(pattern, header, re.IGNORECASE)
        if m:
            result["methods"][method] = m.group(1).strip().lower()

    # Extract domain info
    for key in ("smtp.mailfrom", "header.from", "header.d"):
        pattern = rf'{key}\s*=\s*([^;\s]+)'
        m = re.search(pattern, header, re.IGNORECASE)
        if m:
            result[key.replace(".", "_")] = m.group(1).strip()

    return result


# ---------------------------------------------------------------------------
# SPF check via pyspf
# ---------------------------------------------------------------------------

def check_spf(ip: str, sender: str, helo: str | None = None) -> tuple[str, dict[str, Any]]:
    """
    Check SPF using pyspf.
    Returns (result, details_dict).
    result: pass, fail, softfail, neutral, none, permerror, temperror
    """
    if _is_offline_mode():
        return "none", {"error": "offline_mode", "skipped": True}

    if not ip or not sender:
        return "none", {"error": "missing_ip_or_sender"}

    try:
        # pyspf.check2 returns (result, explanation)
        # ip: sender IP, sender: envelope sender (Return-Path), helo: HELO identity
        result, explanation = spf.check2(ip, sender, helo or sender)
        details = {
            "ip": ip,
            "sender": sender,
            "helo": helo,
            "explanation": explanation,
        }
        return result.lower(), details
    except Exception as e:
        return "temperror", {"error": str(e), "ip": ip, "sender": sender}


# ---------------------------------------------------------------------------
# DKIM check via dkimpy
# ---------------------------------------------------------------------------

def check_dkim(raw_eml: bytes) -> tuple[str, dict[str, Any]]:
    """
    Verify DKIM signature using dkimpy.
    Returns (result, details_dict).
    result: pass, fail, none
    """
    if _is_offline_mode():
        return "none", {"error": "offline_mode", "skipped": True}

    try:
        # Use DKIM class for verification
        # DKIM(message).verify() returns True/False for verification
        # DKIM(message).domain and .selector give signature details
        dk = dkim.DKIM(raw_eml)

        if not dk.present():
            return "none", {"signatures_count": 0}

        # Verify the signature (index 0 = first/topmost signature)
        verify_result = dk.verify()

        # Get signature domain and selector
        d = dk.domain
        s = dk.selector

        if not verify_result:
            return "fail", {
                "domain": d.decode() if isinstance(d, bytes) else d if d else "",
                "selector": s.decode() if isinstance(s, bytes) else s if s else "",
                "signatures_count": 1,
            }

        details = {
            "domain": d.decode() if isinstance(d, bytes) else d if d else "",
            "selector": s.decode() if isinstance(s, bytes) else s if s else "",
            "signatures_count": 1,
        }
        return "pass", details
    except Exception as e:
        return "fail", {"error": str(e)}


# ---------------------------------------------------------------------------
# DMARC check via DNS TXT
# ---------------------------------------------------------------------------

DMARC_TAG_RE = re.compile(r'(\w+)\s*=\s*([^;]+)')


def parse_dmarc_record(txt: str) -> dict[str, Any]:
    """Parse DMARC TXT record into dict."""
    result = {}
    for m in DMARC_TAG_RE.finditer(txt):
        key, val = m.groups()
        result[key.lower()] = val.strip()
    return result


def check_dmarc(from_domain: str) -> tuple[str, dict[str, Any]]:
    """
    Check DMARC policy for domain.
    Returns (policy_result, details_dict).
    policy_result: pass, fail, none
    """
    if _is_offline_mode():
        return "none", {"error": "offline_mode", "skipped": True}

    if not from_domain:
        return "none", {"error": "missing_from_domain"}

    org_domain = get_organizational_domain(from_domain)
    dmarc_domain = f"_dmarc.{org_domain}"

    try:
        txt_records = dns_txt_cached(dmarc_domain)
        dmarc_record = None
        for txt in txt_records:
            if txt.lower().startswith("v=dmarc1"):
                dmarc_record = txt
                break

        if not dmarc_record:
            return "none", {"domain": dmarc_domain, "record": "not_found"}

        parsed = parse_dmarc_record(dmarc_record)
        policy = parsed.get("p", "none").lower()
        sp = parsed.get("sp", policy).lower()
        pct = int(parsed.get("pct", "100"))
        adkim = parsed.get("adkim", "r").lower()  # relaxed (r) or strict (s)
        aspf = parsed.get("aspf", "r").lower()

        details = {
            "domain": dmarc_domain,
            "record": dmarc_record,
            "policy": policy,
            "subdomain_policy": sp,
            "pct": pct,
            "adkim": "strict" if adkim == "s" else "relaxed",
            "aspf": "strict" if aspf == "s" else "relaxed",
        }
        return policy, details

    except Exception as e:
        return "none", {"error": str(e), "domain": dmarc_domain}


# ---------------------------------------------------------------------------
# Main analyzer
# ---------------------------------------------------------------------------

def get_first_trusted_hop_ip(email: ParsedEmail) -> str | None:
    """Extract IP from the first trusted Received header (newest hop)."""
    from ..analyzers.headers import parse_received_header

    for rcv in email.received:
        parsed = parse_received_header(rcv)
        ip = parsed.get("from_ip")
        if ip:
            return ip
    return None


def analyze_auth(email: ParsedEmail, raw_eml: bytes) -> AuthResult:
    """Run SPF, DKIM, DMARC checks with alignment."""
    res = AuthResult()

    # Parse existing Authentication-Results header if present
    auth_header = email.authentication_results
    trusted_auth = False
    if auth_header:
        res.auth_results_header = auth_header
        res.auth_results_parsed = parse_auth_results_header(auth_header)
        # Check if authserv_id is in trusted_relays
        authserv_id = res.auth_results_parsed.get("authserv_id", "").lower()
        trusted_relays = get_settings().trusted_relays_list
        # Check both directions: trust in authserv_id OR authserv_id in trust
        # This handles cases where trusted_relays contains a parent domain
        if authserv_id and (
            any(trust in authserv_id for trust in trusted_relays)
            or any(authserv_id in trust for trust in trusted_relays)
        ):
            trusted_auth = True

    # Get IP for SPF: first trusted hop (newest Received header)
    sender_ip = get_first_trusted_hop_ip(email)

    # Use Return-Path as envelope sender for SPF, fallback to From address
    envelope_sender = email.return_path if email.return_path else email.from_addr
    helo_domain = ""
    # Extract HELO from first Received header
    from ..analyzers.headers import parse_received_header
    if email.received:
        parsed = parse_received_header(email.received[0])
        helo_domain = parsed.get("from_host", "")

    # --- SPF ---
    # First, check if we have SPF result in Authentication-Results header
    # Use it regardless of trusted_auth status (for offline mode or when header is present)
    spf_from_header = None
    if res.auth_results_parsed and "methods" in res.auth_results_parsed:
        spf_from_header = res.auth_results_parsed["methods"].get("spf", "").lower()

    if spf_from_header in ("pass", "fail", "softfail", "neutral", "none"):
        # We have SPF result from header
        res.spf = spf_from_header
        res.details["spf"] = {
            "source": "auth_results_header",
            "authserv_id": res.auth_results_parsed.get("authserv_id", ""),
        }
        # Get the domain from smtp.mailfrom if available, otherwise fall back to envelope_sender
        spf_domain = res.auth_results_parsed.get("smtp_mailfrom", "")
        if spf_domain:
            # smtp.mailfrom can be either "user@domain" or just "domain" (some systems normalize)
            res.spf_domain = spf_domain.split("@")[-1] if "@" in spf_domain else spf_domain
        elif envelope_sender:
            res.spf_domain = envelope_sender.split("@")[-1] if "@" in envelope_sender else ""
        else:
            res.spf_domain = ""  # Will be empty for legitimate newsletter without Return-Path
    else:
        # No SPF result in header, do live check
        spf_result, spf_details = check_spf(sender_ip or "127.0.0.1", envelope_sender, helo_domain)
        res.spf = spf_result
        res.spf_domain = envelope_sender.split("@")[-1] if "@" in envelope_sender else ""
        res.details["spf"] = spf_details

    # --- DKIM ---
    # If we have trusted Authentication-Results, use it
    if trusted_auth and "methods" in res.auth_results_parsed:
        dkim_from_header = res.auth_results_parsed["methods"].get("dkim", "").lower()
        if dkim_from_header in ("pass", "fail", "none"):
            res.dkim = dkim_from_header
            # Get DKIM domain from header.d if available, otherwise fall back to from domain
            res.dkim_domain = res.auth_results_parsed.get("header_d", "")
            if not res.dkim_domain and email.from_addr and "@" in email.from_addr:
                res.dkim_domain = email.from_addr.split("@")[-1]
            res.details["dkim"] = {
                "source": "auth_results_header",
                "authserv_id": res.auth_results_parsed.get("authserv_id", ""),
            }
        else:
            # Fall back to live check
            dkim_result, dkim_details = check_dkim(raw_eml)
            res.dkim = dkim_result
            res.dkim_domain = dkim_details.get("domain", "")
            res.dkim_selector = dkim_details.get("selector", "")
            res.details["dkim"] = dkim_details
    else:
        # Live check
        dkim_result, dkim_details = check_dkim(raw_eml)
        res.dkim = dkim_result
        res.dkim_domain = dkim_details.get("domain", "")
        res.dkim_selector = dkim_details.get("selector", "")
        res.details["dkim"] = dkim_details

    # --- DMARC ---
    from_domain = email.from_addr.split("@")[-1] if "@" in email.from_addr else ""
    # If trusted auth header has DMARC result, use it
    if trusted_auth and "methods" in res.auth_results_parsed:
        dmarc_from_header = res.auth_results_parsed["methods"].get("dmarc", "").lower()
        if dmarc_from_header in ("pass", "fail", "none"):
            res.dmarc = dmarc_from_header
            # Still do DNS lookup for policy details
            dmarc_policy, dmarc_details = check_dmarc(from_domain)
            res.dmarc_policy = dmarc_policy
            res.dmarc_subdomain_policy = dmarc_details.get("subdomain_policy", "none")
            res.dmarc_pct = dmarc_details.get("pct", 100)
            res.details["dmarc"] = dmarc_details
        else:
            dmarc_policy, dmarc_details = check_dmarc(from_domain)
            res.dmarc_policy = dmarc_policy
            res.dmarc_subdomain_policy = dmarc_details.get("subdomain_policy", "none")
            res.dmarc_pct = dmarc_details.get("pct", 100)
            res.details["dmarc"] = dmarc_details
    else:
        dmarc_policy, dmarc_details = check_dmarc(from_domain)
        res.dmarc_policy = dmarc_policy
        res.dmarc_subdomain_policy = dmarc_details.get("subdomain_policy", "none")
        res.dmarc_pct = dmarc_details.get("pct", 100)
        res.details["dmarc"] = dmarc_details

    # DMARC pass requires SPF pass OR DKIM pass WITH alignment
    # In offline mode, alignment is unknown - skip alignment signals
    is_offline = _is_offline_mode()

    spf_aligned = False
    dkim_aligned = False
    if not is_offline:
        spf_aligned = domains_align(
            res.spf_domain, from_domain, dmarc_details.get("aspf", "relaxed")
        )
        dkim_aligned = domains_align(
            res.dkim_domain, from_domain, dmarc_details.get("adkim", "relaxed")
        )

    res.spf_aligned = spf_aligned
    res.dkim_aligned = dkim_aligned

    # Determine DMARC result
    spf_pass = res.spf == "pass"
    dkim_pass = res.dkim == "pass"

    if (spf_pass and spf_aligned) or (dkim_pass and dkim_aligned):
        res.dmarc = "pass"
    elif (
        res.spf in ("fail", "softfail")
        and res.dkim in ("fail", "none")
        and dmarc_policy in ("reject", "quarantine")
    ):
        res.dmarc = "fail"
    else:
        res.dmarc = "fail" if dmarc_policy in ("reject", "quarantine") else "none"

    # --- Signals ---
    if res.spf == "fail":
        res.add_signal(
            name="spf_fail",
            severity=Severity.high,
            weight=1.0,
            evidence=f"SPF fail for {res.spf_domain} (IP: {sender_ip})",
            category="auth",
        )
    elif res.spf == "softfail":
        res.add_signal(
            name="spf_softfail",
            severity=Severity.med,
            weight=0.7,
            evidence=f"SPF softfail for {res.spf_domain} (IP: {sender_ip})",
            category="auth",
        )
    # Note: "none" means no SPF record or offline mode - don't add signal in offline mode
    # as we can't verify; in online mode, "none" is a legitimate result
    elif res.spf == "pass":
        res.add_signal(
            name="spf_pass",
            severity=Severity.info,
            weight=0.1,
            evidence=f"SPF pass for {res.spf_domain}",
            category="auth",
        )

    if res.dkim == "fail":
        res.add_signal(
            name="dkim_fail",
            severity=Severity.high,
            weight=1.0,
            evidence=f"DKIM verification failed (d={res.dkim_domain}, s={res.dkim_selector})",
            category="auth",
        )
    # Note: "none" means no DKIM signature or offline mode - don't add signal in offline mode
    # as we can't verify; in online mode, "none" is a legitimate result
    elif res.dkim == "pass":
        res.add_signal(
            name="dkim_pass",
            severity=Severity.info,
            weight=0.1,
            evidence=f"DKIM pass (d={res.dkim_domain}, s={res.dkim_selector})",
            category="auth",
        )

    # Only add alignment signals when we can verify
    if not is_offline:
        if not res.spf_aligned:
            res.add_signal(
                name="spf_misaligned",
                severity=Severity.med,
                weight=0.6,
                evidence=f"SPF domain ({res.spf_domain}) not aligned with From ({from_domain})",
                category="alignment",
            )
        if not res.dkim_aligned:
            res.add_signal(
                name="dkim_misaligned",
                severity=Severity.med,
                weight=0.6,
                evidence=f"DKIM domain ({res.dkim_domain}) not aligned with From ({from_domain})",
                category="alignment",
            )

    if res.dmarc == "fail":
        res.add_signal(
            name="dmarc_fail",
            severity=Severity.high,
            weight=1.0,
            evidence=(
                f"DMARC fail (policy={res.dmarc_policy}, "
                f"SPF aligned={spf_aligned}, DKIM aligned={dkim_aligned})"
            ),
            category="auth",
        )
    # In offline mode, "none" is expected - don't penalize for unknown DMARC policy
    elif res.dmarc == "none" and not is_offline:
        res.add_signal(
            name="dmarc_none",
            severity=Severity.low,
            weight=0.3,
            evidence=f"No DMARC policy or policy=none for {from_domain}",
            category="auth",
        )
    elif res.dmarc == "pass":
        res.add_signal(
            name="dmarc_pass",
            severity=Severity.info,
            weight=0.1,
            evidence=f"DMARC pass (policy={res.dmarc_policy})",
            category="auth",
        )

    res.flags = [s.name for s in res.signals]
    return res
