"""Analysis pipeline - orchestrates all analyzers per CLAUDE.md section 5."""
from __future__ import annotations

import hashlib
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

from .analyzers.auth import analyze_auth
from .analyzers.content_ml import analyze_content
from .analyzers.domainintel import analyze_domain_intel
from .analyzers.headers import analyze_headers
from .analyzers.ipintel import get_ip_intel
from .analyzers.origin import analyze_origin
from .analyzers.parser import parse_eml_bytes
from .analyzers.scoring import compute_verdict
from .analyzers.urls import analyze_urls_attachments
from .config import get_settings
from .db import SessionLocal
from .graph.builder import build_ioc_graph
from .models import IOC, AuditLog, Campaign, Email, EmailIOC, Hop
from .schemas import ParsedEmail, Signal, Severity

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
        self.campaign_id: int | None = None  # Assigned during persistence

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "verdict": self.verdict_result.verdict if self.verdict_result else "unknown",
            "score": self.verdict_result.score if self.verdict_result else 0,
            "confidence": self.verdict_result.confidence if self.verdict_result else 0,
            "reasons": self.verdict_result.reasons if self.verdict_result else [],
            "errors": self.errors,
            "campaign_id": self.campaign_id,
        }


def compute_sha256(data: bytes) -> str:
    """Compute SHA-256 hash of data."""
    return hashlib.sha256(data).hexdigest()


def _is_private_ip(ip: str) -> bool:
    """Check if IP is private."""
    if not ip:
        return True
    private_prefixes = ('10.', '172.16.', '172.17.', '172.18.', '172.19.', '172.20.',
                        '172.21.', '172.22.', '172.23.', '172.24.', '172.25.', '172.26.',
                        '172.27.', '172.28.', '172.29.', '172.30.', '172.31.', '192.168.',
                        '127.', '169.254.', '100.64.')
    return any(ip.startswith(p) for p in private_prefixes) or ip == '::1'


def _get_first_public_origin_ip(origin_hops: list[dict]) -> str | None:
    """Extract the first public IP from the origin hops (walking backward from newest)."""
    for hop in reversed(origin_hops):  # Start from newest (last in list)
        ip = hop.get("from_ip") or hop.get("ip", "")
        if ip and not _is_private_ip(ip):
            return ip
    return None


def _check_esp_origin(ip: str, origin_hops: list[dict]) -> dict | None:
    """Check if IP belongs to a known ESP and return info."""
    from .config import load_ip_fixtures

    fixtures = load_ip_fixtures()
    if not fixtures:
        return None

    for ip_fixture in fixtures:
        if ip_fixture.get("ip") == ip:
            asns = ip_fixture.get("asn_keywords", [])
            for asn in asns:
                asn_lower = asn.lower() if isinstance(asn, str) else str(asn).lower()
                # Check for ESP keywords in ASN
                for esp in ["pepipost", "netcore", "sendgrid", "mailchimp", "amazon", "google", "microsoft", "mailgun", "postmark", "brevo"]:
                    if esp in asn_lower:
                        return {"esp_name": esp, "asn": asn}
    return None


def _enrich_hops_with_geo(hops: list[dict], ip_intel: list[dict]) -> list[dict]:
    """Enrich hop records with geo data from IP intelligence results."""
    ip_intel_map = {}
    for intel in ip_intel:
        ip = intel.get("ip")
        if ip and intel.get("geo"):
            ip_intel_map[ip] = intel

    enriched_hops = []
    for hop in hops:
        enriched_hop = hop.copy()
        ip = hop.get("from_ip")
        if ip and ip in ip_intel_map:
            intel = ip_intel_map[ip]
            geo = intel.get("geo", {})
            enriched_hop["geo_json"] = {
                **geo,
                "asn": intel.get("asn"),
                "asn_org": intel.get("asn_org"),
            }
        enriched_hops.append(enriched_hop)

    return enriched_hops


def _persist_hops(session, email_id: int, hops: list[dict]) -> None:
    """Persist hop records for an email."""
    if not hops:
        return

    for i, hop in enumerate(hops):
        hop_obj = Hop(
            email_id=email_id,
            index=i,
            from_host=hop.get('from_host', ''),
            from_ip=hop.get('from_ip', ''),
            by_host=hop.get('by_host', ''),
            timestamp=(
                datetime.fromisoformat(hop['timestamp'])
                if isinstance(hop.get('timestamp'), str)
                else hop.get('timestamp')
            ),
            is_private=hop.get('is_private', False),
            is_trusted=hop.get('is_trusted', False),
            geo_json=hop.get('geo_json', {}),
        )
        session.add(hop_obj)


def _persist_auth_result(session, email_id: int, auth_result) -> None:
    """Persist authentication result for an email."""
    if not auth_result:
        return

    from .models import AuthResult as AuthResultModel

    existing = session.query(AuthResultModel).filter(AuthResultModel.email_id == email_id).first()

    if existing:
        existing.spf = auth_result.spf
        existing.dkim = auth_result.dkim
        existing.dmarc = auth_result.dmarc
        existing.spf_aligned = auth_result.spf_aligned
        existing.dkim_aligned = auth_result.dkim_aligned
        existing.spf_domain = auth_result.spf_domain
        existing.dkim_domain = auth_result.dkim_domain
        existing.dkim_selector = auth_result.dkim_selector
        existing.dmarc_policy = auth_result.dmarc_policy
        existing.dmarc_subdomain_policy = auth_result.dmarc_subdomain_policy
        existing.dmarc_pct = auth_result.dmarc_pct
        existing.details_json = getattr(auth_result, 'details_json', None)
        existing.flags = getattr(auth_result, 'flags', [])
    else:
        auth_obj = AuthResultModel(
            email_id=email_id,
            spf=auth_result.spf,
            dkim=auth_result.dkim,
            dmarc=auth_result.dmarc,
            spf_aligned=auth_result.spf_aligned,
            dkim_aligned=auth_result.dkim_aligned,
            spf_domain=auth_result.spf_domain,
            dkim_domain=auth_result.dkim_domain,
            dkim_selector=auth_result.dkim_selector,
            dmarc_policy=auth_result.dmarc_policy,
            dmarc_subdomain_policy=auth_result.dmarc_subdomain_policy,
            dmarc_pct=auth_result.dmarc_pct,
            details_json=getattr(auth_result, 'details_json', None),
            flags=getattr(auth_result, 'flags', []),
        )
        session.add(auth_obj)


def _persist_iocs(
    session,
    email_id: int,
    parsed: ParsedEmail,
    origin_hops: list[dict],
    ip_intel: list[dict],
    url_results: list[dict],
    domain_intel: list[dict],
) -> None:
    """Persist IOCs for an email."""
    if not parsed:
        return

    ioc_data = []

    if parsed.from_addr and '@' in parsed.from_addr:
        domain = parsed.from_addr.split('@')[1]
        ioc_data.append(('domain', domain, 'sender_domain'))

    if parsed.reply_to:
        ioc_data.append(('email', parsed.reply_to, 'reply_to'))

    if parsed.return_path and '@' in parsed.return_path:
        domain = parsed.return_path.split('@')[1]
        ioc_data.append(('domain', domain, 'return_path'))

    for hop in origin_hops:
        if hop.get('from_ip'):
            ioc_data.append(('ip', hop['from_ip'], 'origin_ip'))

    for ip_info in ip_intel:
        if ip_info.get('ip'):
            ioc_data.append(('ip', ip_info['ip'], 'hopping_ip'))

    if url_results:
        links = getattr(url_results, 'links', [])
        for link in links:
            if isinstance(link, dict) and link.get('url'):
                ioc_data.append(('url', link['url'], 'link'))
                from urllib.parse import urlparse
                parsed = urlparse(link['url'])
                if parsed.netloc:
                    ioc_data.append(('domain', parsed.netloc, 'link_domain'))

    if domain_intel:
        if hasattr(domain_intel, 'domain') and domain_intel.domain:
            for d in domain_intel.domain.split(','):
                d = d.strip()
                if d and '@' in d:
                    d = d.split('@')[-1]
                if d:
                    ioc_data.append(('domain', d, 'sender_domain_intel'))

        if hasattr(domain_intel, 'signals'):
            import re
            domain_pattern = r'\b([a-zA-Z0-9](?:[a-zA-Z0-9-]+[a-zA-Z0-9])?\.[a-zA-Z]{2,})\b'
            for sig in domain_intel.signals:
                if hasattr(sig, 'evidence') and sig.evidence:
                    match = re.search(domain_pattern, sig.evidence)
                    if match:
                        ioc_data.append(('domain', match.group(1), 'domain_intel'))

    seen_iocs = set()
    for ioc_type, value, role in ioc_data:
        key = (ioc_type, value)
        if key in seen_iocs:
            continue
        seen_iocs.add(key)

        ioc = session.query(IOC).filter_by(type=ioc_type, value=str(value)).first()
        if not ioc:
            ioc = IOC(type=ioc_type, value=str(value))
            session.add(ioc)
            session.flush()

        existing = session.query(EmailIOC).filter_by(email_id=email_id, ioc_id=ioc.id).first()
        if not existing:
            email_ioc = EmailIOC(email_id=email_id, ioc_id=ioc.id, role=role)
            session.add(email_ioc)


def _propagate_campaign_association(session, email: Email, campaign_id: int) -> None:
    """Find other emails with the same IOCs and add them to the same campaign."""
    from .models import Campaign as CampaignModel

    target_campaign = session.query(CampaignModel).filter(CampaignModel.id == campaign_id).first()

    email_iocs = session.query(EmailIOC).filter(EmailIOC.email_id == email.id).all()

    campaign_ids_to_merge = set()

    for ei in email_iocs:
        other_emails = session.query(Email).join(
            EmailIOC, Email.id == EmailIOC.email_id
        ).filter(
            EmailIOC.ioc_id == ei.ioc_id,
            Email.id != email.id,
        ).all()

        for other_email in other_emails:
            if other_email.campaign_id and other_email.campaign_id != campaign_id:
                campaign_ids_to_merge.add(other_email.campaign_id)
            elif not other_email.campaign_id:
                other_email.campaign_id = campaign_id

    for other_campaign_id in campaign_ids_to_merge:
        if other_campaign_id == campaign_id:
            continue

        other_emails = session.query(Email).filter(Email.campaign_id == other_campaign_id).all()

        for other_email in other_emails:
            other_email.campaign_id = campaign_id

        other_campaign = session.query(CampaignModel).filter(CampaignModel.id == other_campaign_id).first()
        if other_campaign:
            current_summary = target_campaign.summary if isinstance(target_campaign.summary, dict) else {}
            old_summary = other_campaign.summary if isinstance(other_campaign.summary, dict) else {}

            existing_emails = current_summary.get('email_ids', [])
            old_emails = old_summary.get('email_ids', [])
            current_summary['email_ids'] = existing_emails + old_emails

            if 'merged' in current_summary:
                current_summary['merged'].append(other_campaign_id)
            else:
                current_summary['merged'] = [other_campaign_id]

            target_campaign.summary = current_summary

        session.query(CampaignModel).filter(CampaignModel.id == other_campaign_id).delete()

    session.commit()


def _write_audit_entry(action: str, email_id: str, actor: str = "pipeline") -> None:
    """Write hash-chained audit log entry."""
    try:
        with SessionLocal() as session:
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
        hash_input = f"{prev_hash}{entry.ts}{entry.actor}{entry.action}{entry.email_id}"
        expected_hash = hashlib.sha256(hash_input.encode()).hexdigest()
        if entry.entry_hash != expected_hash:
            return {
                "valid": False,
                "message": f"Chain broken at entry {entry.id}",
                "expected": expected_hash,
                "actual": entry.entry_hash,
            }
        prev_hash = entry.entry_hash

    return {"valid": True, "total_entries": len(entries)}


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
        from .db import engine
        from .models import Base
        Base.metadata.create_all(bind=engine)
    except Exception:
        pass  # Non-critical if database unavailable

    # 1. Ingest - store evidence
    evidence_path = Path(DATA_DIR) / "evidence" / f"{sha256}.eml"
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    if not evidence_path.exists():  # Don't overwrite existing
        evidence_path.write_bytes(raw_email)
        evidence_path.chmod(0o444)  # Read-only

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
        result.origin_hops = _enrich_hops_with_geo(result.origin_hops, result.ip_intel)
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
        all_signals = []

        # Header signals
        if hasattr(result, 'header_signals'):
            all_signals.extend(result.header_signals)

        # Authentication signals
        if result.auth_result:
            all_signals.extend(result.auth_result.signals)

            # Add negative signals for auth pass (reduces risk)
            if result.auth_result.spf == "pass" and result.auth_result.spf_aligned:
                all_signals.append(Signal(
                    name="auth_pass",
                    severity=Severity.info,
                    weight=0.3,
                    evidence=f"SPF pass with alignment for {result.auth_result.spf_domain}",
                    category="auth_benign",
                    signal_reduction=0.2,
                ))
            if result.auth_result.dkim == "pass" and result.auth_result.dkim_aligned:
                all_signals.append(Signal(
                    name="dkim_pass",
                    severity=Severity.info,
                    weight=0.3,
                    evidence=f"DKIM pass with alignment (d={result.auth_result.dkim_domain}, s={result.auth_result.dkim_selector})",
                    category="auth_benign",
                    signal_reduction=0.15,
                ))

        # Content ML and BEC signals
        ml_phish_prob = 0.0
        if result.content_result:
            # Handle numpy string keys in probabilities dict
            probs = result.content_result.probabilities
            phishing_key = next((k for k in probs.keys() if str(k) == "phishing"), None)
            ml_phish_prob = float(probs.get(phishing_key, 0.0)) if phishing_key else 0.0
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

        # IP/Tor/VPN signals from IP intel
        for ip_info in result.ip_intel:
            if ip_info.get("is_tor_exit"):
                all_signals.append(Signal(
                    name="tor_exit",
                    severity=Severity.high,
                    weight=0.9,
                    evidence=f"Tor exit node detected: {ip_info.get('ip')}",
                    category="ip",
                ))
            if ip_info.get("is_vpn_proxy"):
                all_signals.append(Signal(
                    name="vpn_proxy",
                    severity=Severity.med,
                    weight=0.4,
                    evidence=f"VPN/proxy detected: {ip_info.get('ip')}",
                    category="ip",
                ))
            if ip_info.get("is_cloud"):
                all_signals.append(Signal(
                    name="cloud_hosting",
                    severity=Severity.info,
                    weight=0.1,
                    evidence=f"Cloud hosting: {ip_info.get('ip')} ({ip_info.get('asn_org', '')})",
                    category="ip",
                ))

        # ESP detection
        origin_ip = _get_first_public_origin_ip(result.origin_hops)
        if origin_ip:
            esp_info = _check_esp_origin(origin_ip, result.origin_hops)
            if esp_info:
                all_signals.append(Signal(
                    name="esp_detected",
                    severity=Severity.info,
                    weight=0.1,
                    evidence=f"Email sent via ESP: {esp_info.get('esp_name', 'unknown')} (IP: {origin_ip})",
                    category="benign",
                    signal_reduction=0.05,
                ))

        # Compute verdict
        result.verdict_result = compute_verdict(
            signals=all_signals,
            ml_phish_prob=ml_phish_prob,
            auth_result=result.auth_result,
            origin_hops=result.origin_hops,
            errors=result.errors,
            reply_to_domain=result.parsed.reply_to.split('@')[-1] if result.parsed.reply_to and '@' in result.parsed.reply_to else "",
            from_domain=result.parsed.from_addr.split('@')[-1] if result.parsed.from_addr and '@' in result.parsed.from_addr else "",
        )
    except Exception as e:
        result.errors.append(f"Scoring error: {str(e)}")
        result.verdict_result = compute_verdict([], 0.0, None, [], result.errors)

    # 11. Build IOC graph
    try:
        build_ioc_graph(
            parsed=result.parsed,
            origin_hops=result.origin_hops,
            ip_intel=result.ip_intel,
            url_results=result.url_results,
            domain_intel=result.domain_intel,
            verdict=result.verdict_result,
        )
    except Exception as e:
        result.errors.append(f"Graph build error: {str(e)}")

    # 12. Persist
    try:
        with SessionLocal() as session:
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
                session.flush()

                _persist_hops(session, email.id, result.origin_hops)
                _persist_auth_result(session, email.id, result.auth_result)
                _persist_iocs(
                    session, email.id, result.parsed,
                    result.origin_hops, result.ip_intel,
                    result.url_results, result.domain_intel
                )

                from .graph.campaigns import _find_existing_campaign_by_shared_ioc
                existing_campaign = _find_existing_campaign_by_shared_ioc(session, email)

                if existing_campaign:
                    email.campaign_id = existing_campaign.id
                    _propagate_campaign_association(session, email, existing_campaign.id)
                else:
                    now = datetime.utcnow()
                    campaign = Campaign(
                        name=f"Campaign-{now.strftime('%Y%m%d%H%M%S')}",
                        summary={'created_at': now.isoformat()},
                    )
                    session.add(campaign)
                    session.flush()
                    email.campaign_id = campaign.id
                    _propagate_campaign_association(session, email, campaign.id)
            else:
                email.verdict = result.verdict_result.verdict
                email.risk_score = result.verdict_result.score
                email.confidence = result.verdict_result.confidence
                email.summary_json = result.verdict_result.to_dict()

                _persist_hops(session, email.id, result.origin_hops)
                _persist_auth_result(session, email.id, result.auth_result)

                if not email.campaign_id:
                    from .graph.campaigns import _find_existing_campaign_by_shared_ioc
                    campaign = _find_existing_campaign_by_shared_ioc(session, email)
                    if campaign:
                        email.campaign_id = campaign.id
                        _propagate_campaign_association(session, email, campaign.id)

            session.commit()
            result.campaign_id = email.campaign_id
    except Exception as e:
        result.errors.append(f"Persistence error: {str(e)}")

    return result


def recluster_emails_into_campaigns(session, batch_size: int = 100) -> None:
    """Re-cluster all emails into campaigns based on shared IOCs."""
    from .graph.campaigns import find_campaigns

    session.query(Email).update({Email.campaign_id: None})
    session.query(Campaign).delete()
    session.commit()

    campaigns = find_campaigns(session_override=session)

    for campaign in campaigns:
        session.add(campaign)
        session.flush()

        email_ids = campaign.summary.get('email_ids', []) if isinstance(campaign.summary, dict) else []
        for node in email_ids:
            if isinstance(node, dict) and 'email_id' in node:
                email_id = node['email_id']
            else:
                email_id = node
            email = session.query(Email).filter(Email.id == email_id).first()
            if email:
                email.campaign_id = campaign.id

        session.commit()
