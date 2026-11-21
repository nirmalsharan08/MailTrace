"""Header forensics analyzer per CLAUDE.md section 6.1."""
from __future__ import annotations

import re
from email.utils import parsedate_to_datetime
from typing import Any

import tldextract

from ..schemas import HeaderAnalysis, ParsedEmail, Severity

# ---------------------------------------------------------------------------
# Constants / patterns
# ---------------------------------------------------------------------------

BRAND_KEYWORDS = {
    "microsoft", "google", "amazon", "paypal", "apple", "facebook", "instagram",
    "linkedin", "twitter", "netflix", "adobe", "dropbox", "salesforce", "github",
    "gitlab", "atlassian", "slack", "zoom", "teams", "office365", "outlook",
    "gmail", "yahoo", "hotmail", "aol", "protonmail", "icloud",
    "sbi", "hdfc", "icici", "axis", "kotak", "pnb", "bob", "canara", "union",
    "india post", "income tax", "gov.in", "nic.in",
}

FREEMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "yahoo.co.in", "aol.com", "proton.me", "protonmail.com",
    "icloud.com", "me.com", "mac.com", "yandex.com", "mail.ru",
}

BULK_MAILER_PATTERNS = [
    r"phpmailer", r"python smtplib", r"swiftmailer", r"mailgun", r"sendgrid",
    r"mandrill", r"postmark", r"amazon ses", r"smtp\.com", r"mailchimp",
    r"constant contact", r"campaign monitor", r"mautic", r"django mail",
    r"nodemailer", r"actionmailer", r"laravel mail", r"thunderbird",
]

IP_IN_BRACKETS_RE = re.compile(r"\[([0-9a-fA-F:.]+)\]")
RECEIVED_FROM_RE = re.compile(r"from\s+(\S+)\s+(?:\(([^)]*)\))?", re.IGNORECASE)
RECEIVED_BY_RE = re.compile(r"by\s+(\S+)", re.IGNORECASE)
RECEIVED_WITH_RE = re.compile(r"with\s+(\S+)", re.IGNORECASE)
RECEIVED_DATE_RE = re.compile(r";\s*(.+)$")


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


def domains_match(d1: str, d2: str) -> bool:
    """Check if two domains match at organizational level."""
    return get_organizational_domain(d1) == get_organizational_domain(d2)


def extract_domain_from_email(email: str) -> str:
    """Extract domain from email address."""
    if "@" in email:
        return email.split("@")[-1].lower()
    return ""


def parse_received_header(value: str) -> dict[str, Any]:
    """Parse a Received header into components."""
    result: dict[str, Any] = {"raw": value}

    # from host (HELO)
    m = RECEIVED_FROM_RE.search(value)
    if m:
        result["from_host"] = m.group(1).strip()
        result["from_rdns"] = m.group(2).strip() if m.group(2) else ""
        # Extract IP from rdns field (e.g., "mail.example.com [192.0.2.1]")
        ip_match = IP_IN_BRACKETS_RE.search(result["from_rdns"])
        result["from_ip"] = ip_match.group(1) if ip_match else ""

    # by host
    m = RECEIVED_BY_RE.search(value)
    if m:
        result["by_host"] = m.group(1).strip()

    # with protocol
    m = RECEIVED_WITH_RE.search(value)
    if m:
        result["protocol"] = m.group(1).strip()

    # timestamp
    m = RECEIVED_DATE_RE.search(value)
    if m:
        date_str = m.group(1).strip()
        result["timestamp_str"] = date_str
        try:
            result["timestamp"] = parsedate_to_datetime(date_str)
        except Exception:
            result["timestamp"] = None

    return result


def is_private_ip(ip: str) -> bool:
    """Check if IP is private (RFC1918, loopback, link-local, CGNAT)."""
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or (addr.version == 4 and addr in ipaddress.IPv4Network("100.64.0.0/10"))
        )
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Main analyzer
# ---------------------------------------------------------------------------

def analyze_headers(email: ParsedEmail) -> HeaderAnalysis:
    """Run all header forensic checks per section 6.1."""
    res = HeaderAnalysis()
    from_display = email.from_display
    from_addr = email.from_addr
    return_path = email.return_path
    reply_to = email.reply_to
    message_id = email.message_id
    date_hdr = email.date
    received = email.received
    x_mailer = email.x_mailer or email.user_agent or ""

    from_domain = extract_domain_from_email(from_addr)
    return_path_domain = extract_domain_from_email(return_path)
    reply_to_domain = extract_domain_from_email(reply_to)

    # 1. From domain != Return-Path domain, or != Reply-To domain
    if from_domain and return_path_domain and not domains_match(from_domain, return_path_domain):
        res.add_signal(
            name="from_returnpath_mismatch",
            severity=Severity.high,
            weight=1.0,
            evidence=f"From domain ({from_domain}) != Return-Path domain ({return_path_domain})",
            category="header",
        )
    if from_domain and reply_to_domain and not domains_match(from_domain, reply_to_domain):
        res.add_signal(
            name="from_replyto_mismatch",
            severity=Severity.med,
            weight=0.8,
            evidence=f"From domain ({from_domain}) != Reply-To domain ({reply_to_domain})",
            category="header",
        )

    # 2. Display name contains different email address or known brand/exec while domain doesn't match
    display_lower = from_display.lower()
    for brand in BRAND_KEYWORDS:
        if brand in display_lower and from_domain and brand not in from_domain:
            res.add_signal(
                name="display_name_brand_mismatch",
                severity=Severity.high,
                weight=1.0,
                evidence=f"Display name contains '{brand}' but From domain is '{from_domain}'",
                category="impersonation",
            )
            break

    # Also check for email in display name that doesn't match from_addr
    email_in_display = re.search(r"[\w.+-]+@[\w.-]+\.\w+", display_lower)
    if email_in_display:
        display_email = email_in_display.group(0).lower()
        display_domain = extract_domain_from_email(display_email)
        if display_email != from_addr.lower() and not domains_match(display_domain, from_domain):
            res.add_signal(
                name="display_name_email_mismatch",
                severity=Severity.med,
                weight=0.7,
                evidence=f"Display name contains email '{display_email}' but From is '{from_addr}'",
                category="header",
            )

    # 3. Message-ID domain does not match From domain, or missing/malformed
    if message_id:
        msg_id_domain = ""
        if "@" in message_id:
            msg_id_domain = message_id.split("@")[-1].strip(">")
        # Skip signal if msg_id_domain is a placeholder like "example.com"
        placeholder_domains = {"example.com", "test.com", "invalid", "localhost"}
        if msg_id_domain and from_domain and not domains_match(msg_id_domain, from_domain):
            if msg_id_domain.lower() not in placeholder_domains:
                res.add_signal(
                    name="message_id_domain_mismatch",
                    severity=Severity.low,
                    weight=0.1,  # Lower weight - this is a minor indicator
                    evidence=f"Message-ID domain ({msg_id_domain}) != From domain ({from_domain})",
                    category="header",
                )
    else:
        res.add_signal(
            name="message_id_missing",
            severity=Severity.low,
            weight=0.3,
            evidence="Message-ID header is missing",
            category="header",
        )

    # 4. Date issues: far in future/past, or earlier than first Received
    if date_hdr:
        try:
            msg_date = parsedate_to_datetime(date_hdr)
            from datetime import datetime, timedelta, timezone
            now = datetime.now(timezone.utc)
            # Only flag if date is MORE than 1 year in the past or more than 30 days in the future
            if msg_date > now + timedelta(days=30):
                res.add_signal(
                    name="date_future",
                    severity=Severity.med,
                    weight=0.5,
                    evidence=f"Date header is in the future: {msg_date}",
                    category="header",
                )
            elif msg_date < now - timedelta(days=365):
                res.add_signal(
                    name="date_ancient",
                    severity=Severity.low,
                    weight=0.2,
                    evidence=f"Date header is very old: {msg_date}",
                    category="header",
                )
            # Compare with first Received
            first_received_date = None
            for rcv in received:
                parsed = parse_received_header(rcv)
                if parsed.get("timestamp"):
                    first_received_date = parsed["timestamp"]
                    break
            if first_received_date and msg_date < first_received_date - timedelta(minutes=30):
                first_rcv = first_received_date
                res.add_signal(
                    name="date_before_received",
                    severity=Severity.med,
                    weight=0.6,
                    evidence=f"Date header ({msg_date}) is earlier than first Received ({first_rcv})",
                    category="header",
                )
                res.date_issues.append("date_before_first_received")
        except Exception:
            res.add_signal(
                name="date_unparsable",
                severity=Severity.low,
                weight=0.2,
                evidence=f"Could not parse Date header: {date_hdr}",
                category="header",
            )
            res.date_issues.append("unparsable")

    # 5. Received timestamps go backwards (clock skew tolerance)
    # Received headers are ordered newest-first; reverse for chronological order
    res.received_count = len(received)
    parsed_received = [parse_received_header(r) for r in received]
    # Reverse so oldest (earliest) is first
    parsed_received.reverse()
    prev_ts = None
    backward_count = 0
    for rcv in parsed_received:
        ts = rcv.get("timestamp")
        if ts and prev_ts and ts > prev_ts + timedelta(minutes=5):
            backward_count += 1
        if ts:
            prev_ts = ts
    if backward_count > 0:
        res.received_backward = True
        res.add_signal(
            name="received_timestamps_backward",
            severity=Severity.med,
            weight=0.5,
            evidence=f"{backward_count} Received timestamp(s) appear out of order",
            category="header",
        )

    # 6. Only 0-1 Received headers on mail claiming big provider
    if res.received_count <= 1 and from_domain:
        big_providers = {
            "gmail.com", "outlook.com", "hotmail.com", "yahoo.com",
            "google.com", "microsoft.com"
        }
        if any(p in from_domain for p in big_providers):
            res.add_signal(
                name="too_few_received_headers",
                severity=Severity.med,
                weight=0.6,
                evidence=f"Only {res.received_count} Received header(s) for big provider ({from_domain})",
                category="header",
            )

    # 7. Multiple From headers or header injection patterns
    from_headers = email.get_all_headers("From")
    if len(from_headers) > 1:
        res.add_signal(
            name="multiple_from_headers",
            severity=Severity.high,
            weight=1.0,
            evidence=f"Multiple From headers found: {from_headers}",
            category="injection",
        )
    # Check for embedded newlines in key headers
    for hdr_name in ["From", "To", "Subject", "Return-Path"]:
        val = email.get_header(hdr_name)
        if "\n" in val or "\r" in val:
            res.add_signal(
                name="header_injection_newline",
                severity=Severity.high,
                weight=1.0,
                evidence=f"Embedded newline in {hdr_name} header",
                category="injection",
            )
            res.injection_patterns.append(hdr_name)

    # 8. X-Mailer/User-Agent looks like bulk mailer or scripting library
    ua_lower = x_mailer.lower()
    for pattern in BULK_MAILER_PATTERNS:
        if re.search(pattern, ua_lower, re.IGNORECASE):
            res.bulk_mailer_detected = True
            res.add_signal(
                name="bulk_mailer_detected",
                severity=Severity.low,
                weight=0.3,
                evidence=f"User-Agent/X-Mailer matches bulk mailer pattern: {pattern}",
                category="header",
            )
            break

    # 9. Free-mail sender claiming corporate/exec identity
    if from_domain in FREEMAIL_DOMAINS:
        # Check if display name looks like a corporate identity
        corporate_terms = ["ceo", "cto", "cfo", "director", "manager", "president", "vp", "vice president",
                           "hr", "finance", "accounting", "payroll", "security", "it support", "helpdesk",
                           "admin", "administrator", "support", "noreply", "no-reply"]
        for term in corporate_terms:
            if term in display_lower:
                res.free_mail_spoof = True
                res.add_signal(
                    name="freemail_corporate_impersonation",
                    severity=Severity.high,
                    weight=1.0,
                    evidence=f"Free-mail sender ({from_addr}) with corporate display name term '{term}'",
                    category="impersonation",
                )
                break

    # Set flags
    res.flags = [s.name for s in res.signals]
    res.message_id_domain = msg_id_domain if message_id and "@" in message_id else ""

    # Details for UI
    res.details = {
        "from_domain": from_domain,
        "return_path_domain": return_path_domain,
        "reply_to_domain": reply_to_domain,
        "message_id_domain": res.message_id_domain,
        "received_count": res.received_count,
        "display_name": from_display,
        "x_mailer": x_mailer,
    }

    return res
