"""Email parser: .eml bytes -> structured ParsedEmail (no attachment execution)."""
from __future__ import annotations

import hashlib
import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from typing import Any

from bs4 import BeautifulSoup

from ..schemas import ParsedEmail, ParsedHeader


# ---------------------------------------------------------------------------
# Header helpers
# ---------------------------------------------------------------------------

def decode_header_value(value: str) -> str:
    """Decode RFC 2047 encoded words in header value."""
    from email.header import decode_header

    parts = decode_header(value)
    decoded = []
    for part, encoding in parts:
        if isinstance(part, bytes):
            try:
                decoded.append(part.decode(encoding or "utf-8", errors="replace"))
            except Exception:
                decoded.append(part.decode("utf-8", errors="replace"))
        else:
            decoded.append(part)
    return "".join(decoded)


def extract_email_address(raw: str) -> str:
    """Return the email address part from 'Display Name <addr@domain>'."""
    _, addr = parseaddr(raw)
    return addr.lower()


def extract_display_name(raw: str) -> str:
    """Return the display name part from 'Display Name <addr@domain>'."""
    name, _ = parseaddr(raw)
    return decode_header_value(name)


# ---------------------------------------------------------------------------
# Body extraction
# ---------------------------------------------------------------------------

def extract_bodies(msg: EmailMessage) -> tuple[str, str]:
    """Return (text_body, html_body) from the email message."""
    text_parts = []
    html_parts = []

    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = part.get_content_disposition()
            if disp == "attachment":
                continue
            payload = part.get_payload(decode=True)
            if payload is None:
                continue
            if ctype == "text/plain":
                text_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
            elif ctype == "text/html":
                html_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
    else:
        ctype = msg.get_content_type()
        payload = msg.get_payload(decode=True)
        if payload is not None:
            if ctype == "text/plain":
                text_parts.append(payload.decode(msg.get_content_charset() or "utf-8", errors="replace"))
            elif ctype == "text/html":
                html_parts.append(payload.decode(msg.get_content_charset() or "utf-8", errors="replace"))

    return "\n".join(text_parts), "\n".join(html_parts)


# ---------------------------------------------------------------------------
# Link extraction from HTML
# ---------------------------------------------------------------------------

URL_RE = re.compile(r'https?://[^\s<>"\'\)]+', re.IGNORECASE)

def extract_links(html: str) -> list[dict[str, Any]]:
    """Extract links from HTML body with anchor text and flags."""
    if not html:
        return []

    links: list[dict[str, Any]] = []
    soup = BeautifulSoup(html, "html.parser")

    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        text = a.get_text(strip=True)[:200]
        if not href:
            continue

        # Basic flags
        flags = []
        if href.startswith("http://"):
            flags.append("http")
        if "@" in href and "//" in href:
            # user@pass in URL or confusing
            pass
        # shortener detection
        shorteners = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "adf.ly"}
        from urllib.parse import urlparse
        try:
            host = urlparse(href).netloc.lower()
            if any(s in host for s in shorteners):
                flags.append("shortener")
        except Exception:
            pass

        links.append({"url": href, "anchor_text": text, "flags": flags})

    # Also extract bare URLs from text content
    text_content = soup.get_text()
    shortener_domains = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "adf.ly"}
    for m in URL_RE.finditer(text_content):
        url = m.group(0)
        if not any(l["url"] == url for l in links):
            flags = ["bare"]
            try:
                host = urlparse(url).netloc.lower()
                if any(s in host for s in shortener_domains):
                    flags.append("shortener")
            except Exception:
                pass
            links.append({"url": url, "anchor_text": "", "flags": flags})

    return links

# ---------------------------------------------------------------------------
# Attachment metadata extraction (never open/execute)
# ---------------------------------------------------------------------------

DANGEROUS_EXTS = {
    ".exe", ".scr", ".js", ".vbs", ".iso", ".lnk", ".hta",
    ".docm", ".xlsm", ".html", ".htm", ".zip", ".rar", ".one",
}

def extract_attachments(msg: EmailMessage) -> list[dict[str, Any]]:
    """Extract attachment metadata: name, type, size, SHA-256. Never opens/executes."""
    attachments: list[dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            disp = part.get_content_disposition()
            if disp != "attachment":
                continue

            filename = part.get_filename()
            if not filename:
                continue

            payload = part.get_payload(decode=True)
            if payload is None:
                continue

            ctype = part.get_content_type()
            size = len(payload)
            sha256 = hashlib.sha256(payload).hexdigest()

            # Dangerous extension flags
            flags = []
            lower = filename.lower()
            for ext in DANGEROUS_EXTS:
                if lower.endswith(ext):
                    flags.append(f"dangerous_ext:{ext}")
            # Double extension
            if re.search(r'\.\w+\.(exe|scr|js|vbs|zip|rar)$', lower):
                flags.append("double_extension")

            # MIME/extension mismatch
            expected_mime = {
                ".pdf": "application/pdf",
                ".doc": "application/msword",
                ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                ".xls": "application/vnd.ms-excel",
                ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                ".exe": "application/x-msdownload",
            }
            for ext, mime in expected_mime.items():
                if lower.endswith(ext) and ctype != mime:
                    flags.append(f"mime_mismatch:{ctype}_vs_{mime}")

            attachments.append({
                "filename": filename,
                "content_type": ctype,
                "size": size,
                "sha256": sha256,
                "flags": flags,
            })

    return attachments


# ---------------------------------------------------------------------------
# Main parse entry points
# ---------------------------------------------------------------------------

def parse_eml_bytes(raw: bytes) -> ParsedEmail:
    """Parse raw .eml bytes into a structured ParsedEmail object."""
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)

    # Headers
    headers: list[ParsedHeader] = []
    for k, v in msg.items():
        headers.append(ParsedHeader(name=k, value=decode_header_value(v)))

    # Common header fields
    from_raw = msg.get("From", "")
    return_path = msg.get("Return-Path", "")
    reply_to = msg.get("Reply-To", "")
    to_hdr = msg.get("To", "")
    cc_hdr = msg.get("Cc", "")
    subject = decode_header_value(msg.get("Subject", ""))
    message_id = msg.get("Message-ID", "")
    date_hdr = msg.get("Date", "")
    in_reply_to = msg.get("In-Reply-To", "")
    references = msg.get("References", "")
    x_mailer = msg.get("X-Mailer", "")
    user_agent = msg.get("User-Agent", "")
    x_originating_ip = msg.get("X-Originating-IP", "")
    x_sender_ip = msg.get("X-Sender-IP", "")
    auth_results = msg.get("Authentication-Results", "")

    # Received headers (can be multiple)
    received = msg.get_all("Received", []) or []

    # Bodies
    text_body, html_body = extract_bodies(msg)

    # Links
    links = extract_links(html_body)

    # Attachments
    attachments = extract_attachments(msg)

    # SHA-256 of raw bytes
    sha256 = hashlib.sha256(raw).hexdigest()

    return ParsedEmail(
        sha256=sha256,
        raw_size=len(raw),
        headers=headers,
        message_id=message_id.strip("<>"),
        date=date_hdr,
        from_display=extract_display_name(from_raw),
        from_addr=extract_email_address(from_raw),
        return_path=extract_email_address(return_path),
        reply_to=extract_email_address(reply_to),
        to=to_hdr,
        cc=cc_hdr,
        subject=subject,
        in_reply_to=in_reply_to.strip("<>"),
        references=references,
        x_mailer=x_mailer,
        user_agent=user_agent,
        x_originating_ip=x_originating_ip,
        x_sender_ip=x_sender_ip,
        received=received,
        authentication_results=auth_results,
        other_headers={},  # could populate with remaining headers
        body_text=text_body,
        body_html=html_body,
        attachments=attachments,
        links=links,
    )


def parse_eml_file(path: str | Path) -> ParsedEmail:
    """Parse a .eml file from disk."""
    from pathlib import Path
    p = Path(path)
    raw = p.read_bytes()
    return parse_eml_bytes(raw)


def store_evidence(raw: bytes, sha256: str) -> Path:
    """Store raw .eml bytes read-only under data/evidence/<sha256>.eml."""
    from ..config import get_settings
    settings = get_settings()
    evidence_dir = settings.EVIDENCE_DIR if hasattr(settings, "EVIDENCE_DIR") else settings.ensure_dirs() or Path(settings.database_url).parent / "evidence"
    # config.py has EVIDENCE_DIR at module level
    from ..config import EVIDENCE_DIR
    target = EVIDENCE_DIR / f"{sha256}.eml"
    target.write_bytes(raw)
    # Make read-only
    target.chmod(0o444)
    return target
