"""PII masking helpers per CLAUDE.md section 8."""
from __future__ import annotations

import re

from ..config import get_settings

EMAIL_RE = re.compile(r"[\w.\-+]+@[\w.\-]+\.\w+")
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s\-()]{7,}\d)(?!\w)")
CARD_RE = re.compile(r"(?<!\d)(?:\d[ \-]?){13,19}(?!\d)")


def mask_email_address(email: str) -> str:
    """Mask the local part of an email address when MASK_PII is enabled."""
    if not email:
        return email
    if not get_settings().mask_pii:
        return email
    return _redact_email(email)


def _redact_email(email: str) -> str:
    if "@" not in email:
        return email
    local, domain = email.rsplit("@", 1)
    if not local:
        return f"***@{domain}"
    if len(local) <= 2:
        return f"{local[0]}***@{domain}"
    return f"{local[:2]}***@{domain}"


def mask_email(email: str) -> str:
    """Unconditionally mask the local part of an email address."""
    return _redact_email(email)


def mask_pii(text: str) -> str:
    """Mask email addresses, phone numbers, and card-like numbers in *text*."""
    if not text:
        return text
    masked = EMAIL_RE.sub(lambda m: _redact_email(m.group(0)), text)
    masked = CARD_RE.sub(lambda m: f"****-****-****-{re.sub(r'[^0-9]', '', m.group(0))[-4:]}", masked)
    masked = PHONE_RE.sub("***-***-****", masked)
    return masked


def maybe_mask_pii(text: str | None) -> str | None:
    """Mask PII in *text* only when MASK_PII is enabled."""
    if text is None:
        return None
    if not get_settings().mask_pii:
        return text
    return mask_pii(text)
