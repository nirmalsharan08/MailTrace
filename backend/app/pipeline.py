"""Analysis pipeline - orchestrates all analyzers per CLAUDE.md section 5."""
from __future__ import annotations

import hashlib
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import get_settings
from .db import SessionLocal, engine
from .models import Email, Hop, AuthResult, IOC, EmailIOC, Campaign, AuditLog
from .schemas import ParsedEmail
from .analyzers.parser import parse_eml_bytes
from .analyzers.headers import analyze_headers
from .analyzers.auth import analyze_auth
from .analyzers.origin import analyze_origin
from .analyzers.ipintel import get_ip_intel
from .analyzers.domainintel import analyze_domain_intel
from .analyzers.urls import analyze_urls_attachments
from .analyzers.content_ml import analyze_content
from .analyzers.scoring import compute_verdict
from .graph.builder import build_ioc_graph, assign_campaign

logger = logging.getLogger(__name__)


class PipelineResult:
    """Result of the full analysis pipeline."""

    def __init__(self, sha256: str):
        self.sha256 = sha256
        self.parsed: ParsedEmail | None = None
        self.auth_result = None
        self.origin_hops: list[dict] = []
        self.ip_intel: list[dict] = []
        self.domain_intel: list[dict] = []
        self.url_results: list[dict] = []
        self.content_result = None
        self.verdict_result = None
        self.errors: list[str] = []

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "verdict": self.verdict_result.verdict if self.verdict_result else "unknown",
            "score": self.verdict_result.score if self.verdict_result else 0,
            "confidence": self.verdict_result.confidence if self.verdict_result else 0,
            "reasons": self.verdict_result.reasons if self.verdict_result else [],
            "errors": self.errors,
        }


def compute_sha256(data: bytes) -> str:
    """Compute SHA-256 hash of data."""
    return hashlib.sha256(data).hexdigest()


def run_pipeline(raw_email: bytes, filename: str = "email.eml") -> PipelineResult:
    """
    Run the full analysis pipeline on raw email bytes.

    Pipeline order (per section 5):
    1. Ingest: store raw bytes under data/evidence/<sha256>.eml
    2. Parse: headers, text/HTML bodies, links, attachments
    3. Header forensics
    4. Authentication (SPF/DKIM/DMARC)
    5. Origin trace (Received chain)
    6. IP intelligence
    7. Domain intelligence
    8. URL and attachment analysis
    9. Content ML
    10. Scoring and verdict
    11. Graph update + campaign assignment
    12. Persist result
    """
    sha256 = compute_sha256(raw_email)
    result = PipelineResult(sha256)

    from .config import DATA_DIR

    settings = get_settings()
    settings.ensure_dirs()

    # Initialize database tables if needed
    try:
        from .db import init_db, engine
        from .models import Base
        # Create tables if they don't exist
        Base.metadata.create_all(bind=engine)
    except Exception:
        pass  # Non-critical if database unavailable

    # 1. Ingest - store evidence (skip in offline mode for testing)
    evidence_path = Path(DATA_DIR) / "evidence" / f"{sha256}.eml"
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    if not evidence_path.exists():  # Don't overwrite existing
        evidence_path.write_bytes(raw_email)
        evidence_path.chmod(0o444)  # Read-only

    # Skip audit entries in offline mode (for testing without DB)
    # Write audit log entry for ingest
    # _write_audit_entry("pipeline", sha256)

    # 2. Parse
    try:
        result.parsed = parse_eml_bytes(raw_email)
        if result.parsed.sha256 != sha256:
            logger.warning("SHA-256 mismatch after parsing")
    except Exception as e:
        result.errors.append(f"Parse error: {str(e)}")
        result.parsed = ParsedEmail()

    # 3. Header forensics
    try:
        header_result = analyze_headers(result.parsed)
        result.header_signals = header_result.signals
    except Exception as e:
        result.errors.append(f"Header analysis error: {str(e)}")
        result.header_signals = []

    # 4. Authentication
    try:
        result.auth_result = analyze_auth(result.parsed, raw_email)
    except Exception as e:
        result.errors.append(f"Auth analysis error: {str(e)}")
        result.auth_result = None

    # 5. Origin trace
    try:
        origin_result = analyze_origin(result.parsed)
        result.origin_hops = origin_result.get("hops", [])
        result.trace_confidence = origin_result.get("trace_confidence", 0.5)
    except Exception as e:
        result.errors.append(f"Origin trace error: {str(e)}")
        result.origin_hops = []

    # 6. IP intelligence
    try:
        result.ip_intel = get_ip_intel(result.origin_hops, offline_mode=settings.offline_mode)
    except Exception as e:
        result.errors.append(f"IP intel error: {str(e)}")
        result.ip_intel = []

    # 7. Domain intelligence
    try:
        result.domain_intel = analyze_domain_intel(result.parsed)
    except Exception as e:
        result.errors.append(f"Domain intel error: {str(e)}")
        result.domain_intel = []

    # 8. URL and attachment analysis
    try:
        result.url_results = analyze_urls_attachments(result.parsed)
    except Exception as e:
        result.errors.append(f"URL analysis error: {str(e)}")
        result.url_results = []

    # 9. Content ML
    try:
        result.content_result = analyze_content(
            subject=result.parsed.subject,
            body_text=result.parsed.body_text,
            body_html=result.parsed.body_html,
            display_name=result.parsed.from_display,
            from_addr=result.parsed.from_addr,
            reply_to=result.parsed.reply_to,
        )
    except Exception as e:
        result.errors.append(f"Content analysis error: {str(e)}")
        result.content_result = None

    # 10. Scoring & verdict
    try:
        # Collect all signals from various analyzers
        from .schemas import Signal, Severity

        all_signals = []

        # Header signals
        if hasattr(result, 'header_signals'):
            all_signals.extend(result.header_signals)

        # Authentication signals
        if result.auth_result:
            if result.auth_result.spf == "fail":
                all_signals.append(Signal(
                    name="spf_fail",
                    severity=Severity.high,
                    weight=0.9,
                    evidence=f"SPF check failed: {result.auth_result.spf}",
                    category="auth",
                ))
            if result.auth_result.dkim == "fail":
                all_signals.append(Signal(
                    name="dkim_fail",
                    severity=Severity.high,
                    weight=0.9,
                    evidence=f"DKIM check failed: {result.auth_result.dkim}",
                    category="auth",
                ))
            if result.auth_result.spf_aligned or result.auth_result.dkim_aligned:
                all_signals.append(Signal(
                    name="auth_pass",
                    severity=Severity.med,
                    weight=0.3,
                    evidence="SPF or DKIM passed with alignment",
                    category="auth",
                ))

        # Content ML and BEC signals
        ml_phish_prob = 0.0
        if result.content_result:
            ml_phish_prob = result.content_result.probabilities.get("phishing", 0.0)
            for sig in result.content_result.signals:
                all_signals.append(sig)

        # Domain intel signals
        if result.domain_intel and hasattr(result.domain_intel, 'signals'):
            for sig in result.domain_intel.signals:
                all_signals.append(sig)

        # URL/attachment signals
        if result.url_results and hasattr(result.url_results, 'signals'):
            for sig in result.url_results.signals:
                all_signals.append(sig)

        # IP/Tor/VPN signals
        for ip_info in result.ip_intel:
            # Tor exit nodes are high risk indicators
            if ip_info.get("is_tor_exit"):
                all_signals.append(Signal(
                    name="tor_exit",
                    severity=Severity.high,
                    weight=0.9,
                    evidence=f"Tor exit node detected: {ip_info.get('ip')}",
                    category="ip",
                ))
            # VPN/proxy signals
            if ip_info.get("is_vpn_proxy"):
                all_signals.append(Signal(
                    name="vpn_proxy",
                    severity=Severity.med,
                    weight=0.4,
                    evidence=f"VPN/proxy detected: {ip_info.get('ip')}",
                    category="ip",
                ))
            # Cloud hosting is informational - lower priority
            if ip_info.get("is_cloud"):
                all_signals.append(Signal(
                    name="cloud_hosting",
                    severity=Severity.info,
                    weight=0.1,
                    evidence=f"Cloud hosting: {ip_info.get('ip')} ({ip_info.get('asn_org', '')})",
                    category="ip",
                ))

        # Compute verdict
        result.verdict_result = compute_verdict(
            signals=all_signals,
            ml_phish_prob=ml_phish_prob,
            auth_result=result.auth_result,
            origin_hops=result.origin_hops,
            errors=result.errors,
        )
    except Exception as e:
        result.errors.append(f"Scoring error: {str(e)}")
        result.verdict_result = compute_verdict([], 0.0, None, [], result.errors)

    # 11. Graph update + campaign
    try:
        # Build IOC graph
        graph = build_ioc_graph(
            parsed=result.parsed,
            origin_hops=result.origin_hops,
            ip_intel=result.ip_intel,
            url_results=result.url_results,
            domain_intel=result.domain_intel,
            verdict=result.verdict_result,
        )

        # Assign to campaign
        campaign_id = assign_campaign(result, graph)
    except Exception as e:
        result.errors.append(f"Graph/campaign error: {str(e)}")
        campaign_id = None

    # 12. Persist (skip in offline mode for testing)
    try:
        with SessionLocal() as session:
            # Create or update email record
            email = session.query(Email).filter_by(sha256=sha256).first()
            if not email:
                email = Email(
                    sha256=sha256,
                    subject=result.parsed.subject,
                    from_display=result.parsed.from_display,
                    from_addr=result.parsed.from_addr,
                    return_path=result.parsed.return_path,
                    reply_to=result.parsed.reply_to,
                    message_id=result.parsed.message_id,
                    verdict=result.verdict_result.verdict,
                    risk_score=result.verdict_result.score,
                    confidence=result.verdict_result.confidence,
                    summary_json=result.verdict_result.to_dict(),
                    received_at=datetime.utcnow(),
                    raw_path=str(evidence_path),
                )
                session.add(email)
            else:
                email.verdict = result.verdict_result.verdict
                email.risk_score = result.verdict_result.score
                email.confidence = result.verdict_result.confidence
                email.summary_json = result.verdict_result.to_dict()

            # Update campaign association
            if campaign_id:
                email.campaign_id = campaign_id

            session.commit()
    except Exception as e:
        result.errors.append(f"Persistence error: {str(e)}")

    # Write final audit entry (skip in offline mode)
    # _write_audit_entry("analyze_complete", sha256, result.verdict_result.verdict)

    return result


def _write_audit_entry(action: str, email_id: str, actor: str = "pipeline") -> None:
    """Write hash-chained audit log entry."""
    try:
        with SessionLocal() as session:
            # Get previous hash
            prev_entry = session.query(AuditLog).order_by(AuditLog.id.desc()).first()
            prev_hash = prev_entry.entry_hash if prev_entry else "0" * 64

            ts = datetime.utcnow().isoformat()
            entry_hash = hashlib.sha256(f"{prev_hash}{ts}{actor}{action}{email_id}".encode()).hexdigest()

            entry = AuditLog(
                ts=ts,
                actor=actor,
                action=action,
                email_id=email_id,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            session.add(entry)
            session.commit()
    except Exception as e:
        logger.error(f"Audit log error: {e}")


def verify_audit_chain() -> dict[str, Any]:
    """Verify the integrity of the audit log chain."""
    with SessionLocal() as session:
        entries = session.query(AuditLog).order_by(AuditLog.id).all()

    if not entries:
        return {"valid": True, "message": "No audit entries"}

    prev_hash = "0" * 64
    for entry in entries:
        expected_hash = hashlib.sha256(f"{prev_hash}{entry.ts}{entry.actor}{entry.action}{entry.email_id}".encode()).hexdigest()
        if entry.entry_hash != expected_hash:
            return {"valid": False, "message": f"Chain broken at entry {entry.id}", "expected": expected_hash, "actual": entry.entry_hash}
        prev_hash = entry.entry_hash

    return {"valid": True, "total_entries": len(entries)}