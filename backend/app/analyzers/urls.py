"""URL and attachment analysis per CLAUDE.md 6.6."""
from __future__ import annotations

import hashlib
import mimetypes
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

from bs4 import BeautifulSoup

from ..config import get_settings, load_brands
from ..schemas import AnalyzerResult, Severity

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def _get_settings():
    return get_settings()


def _is_offline_mode() -> bool:
    return _get_settings().offline_mode


# ---------------------------------------------------------------------------
# URL flags and detection
# ---------------------------------------------------------------------------

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "lnkd.in", "x.com", "t.ly", "rebrandly.com",
    "cutt.ly", "soo.yt", "y2u.be", "youtu.be", "buff.ly"
}

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".js", ".vbs", ".iso", ".lnk", ".hta",
    ".docm", ".xlsm", ".html", ".htm", ".zip", ".rar", ".one",
    ".pptm", ".ppt", ".ppsx", ".bat", ".cmd", ".ps1", ".reg",
    ".msi", ".dll", ".sys", ".com", ".pif", ".url", ".webloc",
}

DANGEROUS_MIME_TYPES = {
    "application/x-msdownload", "application/x-dosexec",
    "application/x-sh", "application/x-shar", "application/x-bat",
    "text/x-python", "text/javascript", "application/javascript",
    "application/x-javascript", "text/html", "application/html",
}

LOGIN_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "authentication",
    "password", "reset-password", "confirm-account", "validate-account",
}

TRUSTED_AUTH_DOMAINS = {
    "google.com", "microsoft.com", "amazon.com", "paypal.com", "apple.com",
    "github.com", "gitlab.com", "nvidia.com", "supabase.com", "anthropic.com",
    "outlook.com", "live.com", "proton.me", "protonmail.com",
    "steampowered.com", "steamcommunity.com", "epicgames.com", "supercell.com",
    "discord.com", "spotify.com", "netflix.com", "adobe.com", "cloudflare.com",
}

OPEN_REDIRECT_PARAMS = ["url", "redirect", "goto", "next", "return", "dest", "target", "link", "r", "u"]


class URLObj:
    """Extracted URL with analysis results."""
    def __init__(self, url: str, anchor_text: str = ""):
        self.url = url
        self.anchor_text = anchor_text
        self.flags: list[str] = []
        self._analyze()

    def _analyze(self):
        """Analyze URL for suspicious patterns."""
        parsed = urlparse(self.url)
        host = parsed.netloc.lower()

        # IP literal host
        if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', host):
            self.flags.append("ip_literal_host")
        elif re.match(r'^\[?[0-9a-fA-F:]{2,}]?$', host):
            self.flags.append("ip_literal_host")

        # Punycode domain
        if host.startswith("xn--"):
            self.flags.append("punycode")

        # @ in URL (credential in URL)
        if "@" in parsed.netloc or "@" in self.url.split("?")[0]:
            self.flags.append("at_symbol")

        # Non-standard port
        if parsed.port and parsed.port not in (80, 443, 8080, 8443):
            self.flags.append("non_standard_port")

        # URL shortener
        for shortener in URL_SHORTENERS:
            if shortener in host:
                self.flags.append("shortener")
                break

        # data: or javascript: URI
        if self.url.lower().startswith("data:") or self.url.lower().startswith("javascript:"):
            self.flags.append("dangerous_uri")

        # Excessive subdomains
        subdomain_part = host.split(":")[0]  # Remove port
        if subdomain_part.count(".") > 3:
            self.flags.append("excessive_subdomains")

        # Anchor text mismatch
        if self.anchor_text and host:
            anchor_domain = self.anchor_text.lower()
            # Simple check: if anchor text contains a brand but URL doesn't
            anchor_host = re.findall(r'https?://([^/\s]+)', anchor_domain)
            if anchor_host and anchor_host[0] != host:
                self.flags.append("anchor_mismatch")

        # Open redirect detection
        query_params = parse_qs(parsed.query)
        for param in OPEN_REDIRECT_PARAMS:
            values = query_params.get(param, [])
            if any(v.lower().startswith(("http://", "https://", "//")) for v in values):
                self.flags.append("open_redirect")
                break

        # Login/verification keywords with non-brand domain
        url_path_query = f"{parsed.path}?{parsed.query}".lower()
        if any(kw in url_path_query for kw in LOGIN_KEYWORDS):
            known_brands = TRUSTED_AUTH_DOMAINS | {f"{b}.com" for b in load_brands() if b}
            hostname = (parsed.hostname or host).lower()
            if hostname and not any(
                hostname == brand or hostname.endswith(f".{brand}") for brand in known_brands
            ):
                self.flags.append("fake_login_page")


def extract_links(html: str, text: str = "") -> list[dict[str, Any]]:
    """Extract links from HTML and plain text, return with analysis flags."""
    links = []

    if html:
        soup = BeautifulSoup(html, "html.parser")

        # Extract from <a> tags
        for a in soup.find_all("a", href=True):
            url = a["href"].strip()
            text_content = a.get_text(strip=True)[:200]
            if url:
                obj = URLObj(url, text_content)
                links.append({
                    "url": url,
                    "anchor_text": text_content,
                    "flags": obj.flags,
                })

        # Extract from forms
        for form in soup.find_all("form", action=True):
            url = form["action"].strip()
            if url and url.startswith(("http://", "https://")):
                obj = URLObj(url)
                links.append({
                    "url": url,
                    "anchor_text": "form action",
                    "flags": obj.flags,
                })

        # Extract from img src, script src for tracking pixels
        for img in soup.find_all("img", src=True):
            url = img["src"].strip()
            if url and url.startswith(("http://", "https://")):
                obj = URLObj(url)
                links.append({
                    "url": url,
                    "anchor_text": "image",
                    "flags": obj.flags,
                })

    # Extract bare URLs from text
    if text:
        bare_url_re = re.compile(r'https?://[^\s<>"\'()]+', re.IGNORECASE)
        for m in bare_url_re.finditer(text):
            url = m.group(0)
            if not any(link_item["url"] == url for link_item in links):
                obj = URLObj(url)
                links.append({
                    "url": url,
                    "anchor_text": "",
                    "flags": obj.flags,
                })

    return links


# ---------------------------------------------------------------------------
# Attachment analysis
# ---------------------------------------------------------------------------

def analyze_attachment(filename: str, content_type: str, payload: bytes) -> dict[str, Any]:
    """Analyze a single attachment for threats."""
    result = {
        "filename": filename,
        "content_type": content_type,
        "size": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "flags": [],
    }

    # Dangerous extensions
    lower_name = filename.lower()
    for ext in DANGEROUS_EXTENSIONS:
        if lower_name.endswith(ext):
            result["flags"].append(f"dangerous_ext:{ext}")
            break

    # Double extension (e.g., invoice.pdf.exe)
    if re.search(r'\.\w+\.(exe|scr|js|vbs|zip|rar|docm|xlsm)$', lower_name):
        result["flags"].append("double_extension")

    # MIME/extension mismatch
    expected_types = mimetypes.types_map
    for ext, mime in expected_types.items():
        if lower_name.endswith(ext) and content_type and content_type != mime:
            result["flags"].append(f"mime_mismatch:{content_type}_vs_{mime}")
            break

    # Check for password-protected archive hint
    if 'zip' in content_type or 'rar' in content_type:
        if b'PK' in payload[:4] and b'Encrypted' in str(payload[:100]):
            result["flags"].append("encrypted_archive")

    return result


class AttachmentResult(dict):
    """Attachment analysis result."""
    pass


def analyze_attachments(msg) -> list[dict[str, Any]]:
    """Extract and analyze all attachments from an email message."""
    from email.message import EmailMessage

    if not isinstance(msg, EmailMessage):
        return []

    attachments = []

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

            result = analyze_attachment(
                filename,
                part.get_content_type(),
                payload,
            )
            attachments.append(result)

    return attachments


class URLResult(AnalyzerResult):
    """Result of URL and attachment analysis."""
    links: list[dict[str, Any]] = []
    attachments: list[dict[str, Any]] = []
    url_flags: list[str] = []
    attachment_flags: list[str] = []


def analyze_urls(email) -> URLResult:
    """Analyze URLs and attachments from a parsed email (alias for backward compatibility)."""
    return analyze_urls_attachments(email)


def analyze_urls_attachments(email) -> URLResult:
    """Analyze URLs and attachments from a parsed email."""
    res = URLResult()

    html = getattr(email, "body_html", "") or ""
    text = getattr(email, "body_text", "") or ""
    res.links = extract_links(html, text)

    for link in res.links:
        parsed_link = urlparse(link["url"])
        link["domain"] = (parsed_link.hostname or parsed_link.netloc or "").lower()
        link["is_suspicious"] = bool(
            set(link["flags"])
            & {
                "shortener",
                "ip_literal_host",
                "fake_login_page",
                "open_redirect",
                "anchor_mismatch",
                "punycode",
                "at_symbol",
                "dangerous_uri",
            }
        )
        for flag in link["flags"]:
            if flag == "shortener":
                res.add_signal(
                    name="url_shortener",
                    severity=Severity.low,
                    weight=0.3,
                    evidence=f"URL uses shortener: {link['url']}",
                    category="url",
                )
            elif flag == "ip_literal_host":
                res.add_signal(
                    name="url_ip_literal",
                    severity=Severity.med,
                    weight=0.6,
                    evidence=f"URL uses IP literal: {link['url']}",
                    category="url",
                )
            elif flag == "fake_login_page":
                res.add_signal(
                    name="url_fake_login",
                    severity=Severity.low,
                    weight=0.35,
                    evidence=f"Login/verification link on external domain: {link['url']}",
                    category="url",
                )
            elif flag == "open_redirect":
                res.add_signal(
                    name="url_open_redirect",
                    severity=Severity.med,
                    weight=0.6,
                    evidence=f"Open redirect parameter: {link['url']}",
                    category="url",
                )
            elif flag == "anchor_mismatch":
                res.add_signal(
                    name="url_anchor_mismatch",
                    severity=Severity.high,
                    weight=0.85,
                    evidence=f"Link anchor text mismatches URL: {link['url']}",
                    category="url",
                )
            elif flag == "dangerous_uri":
                res.add_signal(
                    name="url_dangerous_uri",
                    severity=Severity.high,
                    weight=0.9,
                    evidence=f"Dangerous URI scheme: {link['url'][:80]}",
                    category="url",
                )

    raw_attachments = getattr(email, "attachments", []) or []
    for att in raw_attachments:
        filename = att.get("filename", "")
        content_type = att.get("content_type", "")
        sha256 = att.get("sha256", "")
        flags = att.get("flags", [])
        is_dangerous = any(
            "dangerous_ext" in f or "double_extension" in f or "mime_mismatch" in f
            for f in flags
        )
        res.attachments.append({
            "filename": filename,
            "content_type": content_type,
            "size": att.get("size", 0),
            "sha256": sha256,
            "flags": flags,
            "is_dangerous": is_dangerous,
        })

        for flag in flags:
            if "dangerous_ext" in flag or "double_extension" in flag:
                res.add_signal(
                    name="dangerous_attachment",
                    severity=Severity.high,
                    weight=1.0,
                    evidence=f"Attachment has {flag}: {filename}",
                    category="attachment",
                )
            elif "mime_mismatch" in flag:
                res.add_signal(
                    name="attachment_mime_mismatch",
                    severity=Severity.med,
                    weight=0.6,
                    evidence=f"Extension/MIME mismatch: {filename}",
                    category="attachment",
                )

    res.url_flags = list({flag for link_item in res.links for flag in link_item["flags"]})
    res.attachment_flags = list({flag for attachment in res.attachments for flag in attachment["flags"]})
    res.details = {"links": res.links, "attachments": res.attachments}

    return res
