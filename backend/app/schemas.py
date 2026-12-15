"""Shared Pydantic models and signal types for analyzers."""
from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Severity(str, Enum):
    info = "info"
    low = "low"
    med = "med"
    high = "high"


SEVERITY_ORDER = {Severity.info: 0, Severity.low: 1, Severity.med: 2, Severity.high: 3}
SEVERITY_MULTIPLIER = {
    Severity.info: 0.0,
    Severity.low: 0.25,
    Severity.med: 0.6,
    Severity.high: 1.0,
}


class Signal(BaseModel):
    """One transparent detection signal produced by an analyzer."""

    model_config = ConfigDict(use_enum_values=False)

    name: str
    severity: Severity
    weight: float
    evidence: str
    category: str = "general"
    signal_reduction: float | None = None  # If > 0, reduces overall risk score (negative signal)


class AnalyzerResult(BaseModel):
    """Base result envelope for every analyzer."""

    model_config = ConfigDict(use_enum_values=False)

    signals: list[Signal] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)

    def add_signal(
        self,
        name: str,
        severity: Severity,
        weight: float,
        evidence: str,
        category: str = "general",
        signal_reduction: float | None = None,
    ) -> Signal:
        s = Signal(
            name=name,
            severity=severity,
            weight=weight,
            evidence=evidence,
            category=category,
            signal_reduction=signal_reduction,
        )
        self.signals.append(s)
        return s

    def add_error(self, message: str) -> None:
        self.errors.append(message)


# ---------------------------------------------------------------------------
# Parsed email
# ---------------------------------------------------------------------------


class ParsedHeader(BaseModel):
    name: str
    value: str


class ParsedEmail(BaseModel):
    """Structured representation of a parsed .eml file."""

    sha256: str = ""
    raw_size: int = 0
    headers: list[ParsedHeader] = Field(default_factory=list)
    message_id: str = ""
    date: str = ""
    from_display: str = ""
    from_addr: str = ""
    return_path: str = ""
    reply_to: str = ""
    to: str = ""
    cc: str = ""
    subject: str = ""
    in_reply_to: str = ""
    references: str = ""
    x_mailer: str = ""
    user_agent: str = ""
    x_originating_ip: str = ""
    x_sender_ip: str = ""
    received: list[str] = Field(default_factory=list)
    authentication_results: str = ""
    other_headers: dict[str, str] = Field(default_factory=dict)

    body_text: str = ""
    body_html: str = ""
    attachments: list[dict[str, Any]] = Field(default_factory=list)
    links: list[dict[str, Any]] = Field(default_factory=list)

    def get_header(self, name: str) -> str:
        n = name.lower()
        for h in self.headers:
            if h.name.lower() == n:
                return h.value
        return ""

    def get_all_headers(self, name: str) -> list[str]:
        n = name.lower()
        return [h.value for h in self.headers if h.name.lower() == n]


# ---------------------------------------------------------------------------
# Authentication result
# ---------------------------------------------------------------------------


class AuthResult(AnalyzerResult):
    """Result of SPF/DKIM/DMARC authentication checks."""

    spf: str = "none"  # pass, fail, softfail, neutral, none, permerror, temperror
    dkim: str = "none"  # pass, fail, none
    dmarc: str = "none"  # pass, fail, none
    spf_aligned: bool = False
    dkim_aligned: bool = False
    spf_domain: str = ""
    dkim_domain: str = ""
    dkim_selector: str = ""
    dmarc_policy: str = "none"
    dmarc_subdomain_policy: str = "none"
    dmarc_pct: int = 100
    auth_results_header: str = ""
    auth_results_parsed: dict[str, Any] = Field(default_factory=dict)
    flags: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Header analysis result
# ---------------------------------------------------------------------------


class HeaderAnalysis(AnalyzerResult):
    flags: list[str] = Field(default_factory=list)
    display_name_mismatch: bool = False
    message_id_domain: str = ""
    date_issues: list[str] = Field(default_factory=list)
    received_backward: bool = False
    received_count: int = 0
    bulk_mailer_detected: bool = False
    free_mail_spoof: bool = False
    injection_patterns: list[str] = Field(default_factory=list)
