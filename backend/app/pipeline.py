"""Analysis pipeline - orchestrates all analyzers per CLAUDE.md section 5."""
from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .analyzers.auth import analyze_auth
from .analyzers.content_ml import analyze_content
from .analyzers.domainintel import analyze_domain_intel
from .analyzers.headers import analyze_headers
from .analyzers.ipintel import get_ip_intel
from .analyzers.origin import analyze_origin
from .analyzers.parser import parse_eml_bytes
from .analyzers.scoring import compute_verdict
from .analyzers.urls import analyze_urls_attachments
from .config import get_settings, load_ip_fixtures
from .db import SessionLocal
from .forensics.custody import store_evidence, write_audit_entry
from .graph.builder import build_ioc_graph
from .models import IOC, Campaign, Email, EmailIOC, Hop
from .models import AuthResult as AuthResultModel
from .schemas import ParsedEmail, Severity, Signal
from .utils.ip import is_private_ip

logger = logging.getLogger(__name__)


def _utc_now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class PipelineResult:
    """Result of the full analysis pipeline."""

    def __init__(self, sha256: str):
        self.sha256 = sha256
        self.parsed: ParsedEmail | None = None
        self.header_signals: list[Signal] = []
        self.auth_result = None
        self.origin_hops: list[dict[str, Any]] = []
        self.verified_region: list[dict[str, Any]] = []
        self.claimed_region: list[dict[str, Any]] = []
        self.trace_confidence: float = 0.5
        self.ip_intel: list[dict[str, Any]] = []
        self.domain_intel: Any = None
        self.url_results: Any = None
        self.content_result = None
        self.verdict_result = None
        self.all_signals: list[Signal] = []
        self.errors: list[str] = []
        self.campaign_id: int | None = None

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


def _get_first_public_origin_ip(origin_hops: list[dict[str, Any]]) -> str | None:
    """Extract the first public IP from the origin hops (oldest first)."""
    for hop in origin_hops:
        ip = hop.get("from_ip") or hop.get("ip", "")
        if ip and not is_private_ip(ip):
            return ip
    return None


def _check_esp_origin(ip: str) -> dict[str, str] | None:
    """Check if IP belongs to a known ESP from offline fixtures."""
    fixtures = load_ip_fixtures()
    if not fixtures:
        return None

    esp_keywords = (
        "pepipost", "netcore", "sendgrid", "mailchimp", "mandrill",
        "amazon", "google", "microsoft", "mailgun", "postmark", "brevo",
    )
    for ip_fixture in fixtures:
        if ip_fixture.get("ip") != ip:
            continue
        for asn in ip_fixture.get("asn_keywords", []):
            asn_lower = str(asn).lower()
            for esp in esp_keywords:
                if esp in asn_lower:
                    return {"esp_name": esp, "asn": str(asn)}
    return None


def _serialize_hops(hops: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert hop dictionaries into JSON-serializable structures."""
    serialized = []
    for i, hop in enumerate(hops):
        ts = hop.get("timestamp")
        if hasattr(ts, "isoformat"):
            ts_val = ts.isoformat()
        elif ts is not None:
            ts_val = str(ts)
        else:
            ts_val = None

        geo = hop.get("geo_json") or {}
        serialized.append({
            "index": hop.get("index", i),
            "from_host": hop.get("from_host", ""),
            "from_ip": hop.get("from_ip", ""),
            "from_rdns": hop.get("from_rdns", ""),
            "by_host": hop.get("by_host", ""),
            "protocol": hop.get("protocol", ""),
            "timestamp": ts_val,
            "timestamp_str": hop.get("timestamp_str", ""),
            "is_private": bool(hop.get("is_private", False)),
            "is_trusted": bool(hop.get("is_trusted", False)),
            "is_suspicious": bool(hop.get("suspicious", hop.get("is_suspicious", False))),
            "helo_rdns_match": bool(hop.get("helo_rdns_match", False)),
            "is_tor_exit": bool(hop.get("is_tor_exit", False)),
            "is_vpn_proxy": bool(hop.get("is_vpn_proxy", False)),
            "is_cloud": bool(hop.get("is_cloud", False)),
            "geo_json": geo,
            "country": geo.get("country", ""),
            "region": geo.get("region", ""),
            "city": geo.get("city", ""),
            "lat": geo.get("lat"),
            "lon": geo.get("lon"),
            "asn": geo.get("asn", ""),
            "asn_org": geo.get("asn_org", ""),
        })
    return serialized


def _enrich_hops_with_geo(
    hops: list[dict[str, Any]],
    ip_intel: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Enrich hop records with geo data and Tor/VPN/Cloud flags from IP intel."""
    ip_intel_map = {info["ip"]: info for info in ip_intel if info.get("ip")}
    enriched_hops = []

    for hop in hops:
        enriched = hop.copy()
        ip = hop.get("from_ip")
        if ip and ip in ip_intel_map:
            intel = ip_intel_map[ip]
            geo = intel.get("geo") or {}
            enriched["geo_json"] = {
                **geo,
                "asn": intel.get("asn"),
                "asn_org": intel.get("asn_org"),
                "is_tor_exit": intel.get("is_tor_exit", False),
                "is_vpn_proxy": intel.get("is_vpn_proxy", False),
                "is_cloud": intel.get("is_cloud", False),
                "confidence": intel.get("confidence"),
            }
            enriched["is_tor_exit"] = bool(intel.get("is_tor_exit", False))
            enriched["is_vpn_proxy"] = bool(intel.get("is_vpn_proxy", False))
            enriched["is_cloud"] = bool(intel.get("is_cloud", False))
        enriched_hops.append(enriched)

    return enriched_hops


def _persist_hops(session, email_id: int, hops: list[dict[str, Any]]) -> None:
    """Persist hop records for an email."""
    session.query(Hop).filter(Hop.email_id == email_id).delete()
    if not hops:
        return

    for i, hop in enumerate(hops):
        ts_val = hop.get("timestamp")
        if isinstance(ts_val, str):
            try:
                ts_val = datetime.fromisoformat(ts_val)
            except ValueError:
                ts_val = None
        if hasattr(ts_val, "tzinfo") and ts_val is not None and ts_val.tzinfo is not None:
            ts_val = ts_val.astimezone(timezone.utc).replace(tzinfo=None)

        session.add(
            Hop(
                email_id=email_id,
                index=hop.get("index", i),
                from_host=hop.get("from_host", ""),
                from_ip=hop.get("from_ip", ""),
                by_host=hop.get("by_host", ""),
                timestamp=ts_val,
                is_private=bool(hop.get("is_private", False)),
                is_trusted=bool(hop.get("is_trusted", False)),
                geo_json=hop.get("geo_json", {}),
            )
        )


def _persist_auth_result(session, email_id: int, auth_result) -> None:
    """Persist authentication result for an email."""
    if not auth_result:
        return

    existing = session.query(AuthResultModel).filter(AuthResultModel.email_id == email_id).first()
    fields = {
        "spf": auth_result.spf,
        "dkim": auth_result.dkim,
        "dmarc": auth_result.dmarc,
        "spf_aligned": auth_result.spf_aligned,
        "dkim_aligned": auth_result.dkim_aligned,
        "spf_domain": auth_result.spf_domain,
        "dkim_domain": auth_result.dkim_domain,
        "dkim_selector": auth_result.dkim_selector,
        "dmarc_policy": auth_result.dmarc_policy,
        "dmarc_subdomain_policy": auth_result.dmarc_subdomain_policy,
        "dmarc_pct": auth_result.dmarc_pct,
        "details_json": getattr(auth_result, "details", None),
        "flags": getattr(auth_result, "flags", []),
    }
    if existing:
        for k, v in fields.items():
            setattr(existing, k, v)
    else:
        session.add(AuthResultModel(email_id=email_id, **fields))


def _persist_iocs(
    session,
    email_id: int,
    parsed: ParsedEmail | None,
    origin_hops: list[dict[str, Any]],
    ip_intel: list[dict[str, Any]],
    url_results: Any,
    domain_intel: Any,
) -> None:
    """Persist IOCs and email-IOC links for an email."""
    if not parsed:
        return

    ioc_data: list[tuple[str, str, str]] = []

    if parsed.from_addr:
        ioc_data.append(("email", parsed.from_addr.lower(), "sent_from"))
        if "@" in parsed.from_addr:
            ioc_data.append(("domain", parsed.from_addr.split("@", 1)[1].lower(), "sender_domain"))

    if parsed.reply_to:
        ioc_data.append(("email", parsed.reply_to.lower(), "reply_to"))

    if parsed.return_path and "@" in parsed.return_path:
        ioc_data.append(("domain", parsed.return_path.split("@", 1)[1].lower(), "return_path"))

    for hop in origin_hops:
        ip = hop.get("from_ip")
        if ip and not is_private_ip(ip):
            ioc_data.append(("ip", ip, "origin_ip"))

    for ip_info in ip_intel:
        ip = ip_info.get("ip")
        if ip and not is_private_ip(ip):
            ioc_data.append(("ip", ip, "origin_ip"))
        asn = ip_info.get("asn")
        if asn:
            ioc_data.append(("asn", str(asn), "in_asn"))

    links = getattr(url_results, "links", None) or []
    for link in links:
        if isinstance(link, dict) and link.get("url"):
            url_str = link["url"]
            ioc_data.append(("url", url_str, "link"))
            parsed_url = urlparse(url_str)
            if parsed_url.hostname:
                ioc_data.append(("domain", parsed_url.hostname.lower(), "link_domain"))

    attachments = getattr(url_results, "attachments", None) or getattr(parsed, "attachments", []) or []
    for att in attachments:
        if isinstance(att, dict) and att.get("sha256"):
            ioc_data.append(("hash", att["sha256"], "attachment_hash"))

    if domain_intel and hasattr(domain_intel, "details"):
        for d_info in (domain_intel.details or {}).get("domains", []):
            dom = d_info.get("domain")
            if dom:
                ioc_data.append(("domain", dom.lower(), "domain_intel"))

    existing_ioc_ids = {
        row[0] for row in session.query(EmailIOC.ioc_id).filter(EmailIOC.email_id == email_id).all()
    }
    seen_iocs: set[tuple[str, str]] = set()
    for ioc_type, value, role in ioc_data:
        clean_val = str(value).strip()
        if not clean_val:
            continue
        key = (ioc_type, clean_val)
        if key in seen_iocs:
            continue
        seen_iocs.add(key)

        ioc = session.query(IOC).filter_by(type=ioc_type, value=clean_val).first()
        if not ioc:
            ioc = IOC(type=ioc_type, value=clean_val)
            session.add(ioc)
            session.flush()
        else:
            ioc.last_seen = _utc_now_naive()

        if ioc.id not in existing_ioc_ids:
            existing_ioc_ids.add(ioc.id)
            session.add(EmailIOC(email_id=email_id, ioc_id=ioc.id, role=role))


def _propagate_campaign_association(session, email: Email, campaign_id: int) -> None:
    """Find other emails sharing strong IOCs and merge into *campaign_id*."""
    from .graph.campaigns import _is_strong_correlation_ioc

    target_campaign = session.query(Campaign).filter(Campaign.id == campaign_id).first()
    email_ioc_rows = (
        session.query(EmailIOC, IOC)
        .join(IOC, EmailIOC.ioc_id == IOC.id)
        .filter(EmailIOC.email_id == email.id)
        .all()
    )

    campaign_ids_to_merge: set[int] = set()
    for ei, ioc in email_ioc_rows:
        if not _is_strong_correlation_ioc(ei, ioc):
            continue
        other_emails = (
            session.query(Email)
            .join(EmailIOC, Email.id == EmailIOC.email_id)
            .filter(EmailIOC.ioc_id == ei.ioc_id, Email.id != email.id)
            .all()
        )
        for other_email in other_emails:
            if other_email.campaign_id and other_email.campaign_id != campaign_id:
                campaign_ids_to_merge.add(other_email.campaign_id)
            elif not other_email.campaign_id:
                other_email.campaign_id = campaign_id

    for other_campaign_id in campaign_ids_to_merge:
        if other_campaign_id == campaign_id:
            continue
        for other_email in session.query(Email).filter(Email.campaign_id == other_campaign_id).all():
            other_email.campaign_id = campaign_id

        other_campaign = session.query(Campaign).filter(Campaign.id == other_campaign_id).first()
        if other_campaign and target_campaign:
            cur_summary = dict(target_campaign.summary) if isinstance(target_campaign.summary, dict) else {}
            old_summary = other_campaign.summary if isinstance(other_campaign.summary, dict) else {}
            cur_summary["email_ids"] = list(
                set(cur_summary.get("email_ids", [])) | set(old_summary.get("email_ids", []))
            )
            merged_list = list(cur_summary.get("merged", []))
            merged_list.append(other_campaign_id)
            cur_summary["merged"] = merged_list
            target_campaign.summary = cur_summary

        session.query(Campaign).filter(Campaign.id == other_campaign_id).delete()

    session.commit()


def _build_summary_snapshot(result: PipelineResult) -> dict[str, Any]:
    """Build full forensic summary JSON stored on Email.summary_json."""
    verdict_dict = result.verdict_result.to_dict() if result.verdict_result else {}
    parsed = result.parsed

    domain_details = []
    if result.domain_intel and hasattr(result.domain_intel, "details"):
        domain_details = (result.domain_intel.details or {}).get("domains", [])

    url_details = []
    att_details = []
    if result.url_results and hasattr(result.url_results, "details"):
        url_details = (result.url_results.details or {}).get("links", [])
        att_details = (result.url_results.details or {}).get("attachments", [])

    ml_result = {}
    bec_patterns = []
    if result.content_result:
        ml_result = {
            "label": result.content_result.label,
            "probabilities": result.content_result.probabilities,
            "top_terms": result.content_result.top_terms,
        }
        bec_patterns = result.content_result.bec_patterns

    raw_headers = ""
    if parsed and parsed.headers:
        raw_headers = "\n".join(f"{h.name}: {h.value}" for h in parsed.headers)

    serialized_hops = _serialize_hops(result.origin_hops)
    origin_ip = _get_first_public_origin_ip(result.origin_hops)

    return {
        **verdict_dict,
        "trace_confidence": result.trace_confidence,
        "origin_ip": origin_ip,
        "verified_region": [
            h.get("from_ip") or h.get("from_host")
            for h in result.verified_region
            if h.get("from_ip") or h.get("from_host")
        ],
        "claimed_region": [
            h.get("from_ip") or h.get("from_host")
            for h in result.claimed_region
            if h.get("from_ip") or h.get("from_host")
        ],
        "signals": [s.model_dump(mode="json") for s in result.all_signals],
        "origin_hops": serialized_hops,
        "ip_intel": result.ip_intel,
        "domain_intel": domain_details,
        "url_results": url_details,
        "attachments": att_details,
        "ml_result": ml_result,
        "bec_patterns": bec_patterns,
        "raw_headers": raw_headers,
        "parsed": {
            "to": parsed.to if parsed else "",
            "cc": parsed.cc if parsed else "",
            "return_path": parsed.return_path if parsed else "",
            "reply_to": parsed.reply_to if parsed else "",
            "x_mailer": parsed.x_mailer if parsed else "",
            "user_agent": parsed.user_agent if parsed else "",
        },
    }


def run_pipeline(raw_email: bytes, filename: str = "email.eml") -> PipelineResult:
    """Run the full analysis pipeline on raw email bytes."""
    del filename
    sha256 = compute_sha256(raw_email)
    result = PipelineResult(sha256)

    settings = get_settings()
    settings.ensure_dirs()

    try:
        from .db import engine
        from .models import Base

        Base.metadata.create_all(bind=engine)
    except Exception:
        pass

    # 1. Ingest - store read-only evidence
    evidence_path: Path | None = None
    try:
        evidence_path = store_evidence(raw_email, sha256)
    except Exception as exc:
        result.errors.append(f"Evidence store error: {exc}")

    # 2. Parse
    try:
        result.parsed = parse_eml_bytes(raw_email)
        if result.parsed.sha256 != sha256:
            logger.warning("SHA-256 mismatch after parsing")
    except Exception as exc:
        result.errors.append(f"Parse error: {exc}")
        result.parsed = ParsedEmail(sha256=sha256)

    # 3. Header forensics
    try:
        header_result = analyze_headers(result.parsed)
        result.header_signals = header_result.signals
    except Exception as exc:
        result.errors.append(f"Header analysis error: {exc}")
        result.header_signals = []

    # 4. Authentication
    try:
        result.auth_result = analyze_auth(result.parsed, raw_email)
    except Exception as exc:
        result.errors.append(f"Auth analysis error: {exc}")
        result.auth_result = None

    # 5. Origin trace
    try:
        origin_result = analyze_origin(result.parsed)
        result.origin_hops = origin_result.get("hops", [])
        result.verified_region = origin_result.get("verified_hops", [])
        result.claimed_region = origin_result.get("claimed_hops", [])
        result.trace_confidence = origin_result.get("trace_confidence", 0.5)
    except Exception as exc:
        result.errors.append(f"Origin trace error: {exc}")
        result.origin_hops = []

    # 6. IP intelligence
    try:
        result.ip_intel = get_ip_intel(result.origin_hops, offline_mode=settings.offline_mode)
        result.origin_hops = _enrich_hops_with_geo(result.origin_hops, result.ip_intel)
    except Exception as exc:
        result.errors.append(f"IP intel error: {exc}")
        result.ip_intel = []

    # 7. Domain intelligence
    try:
        result.domain_intel = analyze_domain_intel(result.parsed)
    except Exception as exc:
        result.errors.append(f"Domain intel error: {exc}")
        result.domain_intel = None

    # 8. URL and attachment analysis
    try:
        result.url_results = analyze_urls_attachments(result.parsed)
    except Exception as exc:
        result.errors.append(f"URL analysis error: {exc}")
        result.url_results = None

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
    except Exception as exc:
        result.errors.append(f"Content analysis error: {exc}")
        result.content_result = None

    # 10. Scoring & verdict
    try:
        all_signals: list[Signal] = []
        all_signals.extend(result.header_signals)

        if result.auth_result:
            all_signals.extend(result.auth_result.signals)
            if result.auth_result.spf == "pass" and result.auth_result.spf_aligned:
                all_signals.append(
                    Signal(
                        name="auth_pass",
                        severity=Severity.info,
                        weight=0.5,
                        evidence=f"SPF pass with alignment for {result.auth_result.spf_domain}",
                        category="auth_benign",
                        signal_reduction=0.35,
                    )
                )
            if result.auth_result.dkim == "pass" and result.auth_result.dkim_aligned:
                all_signals.append(
                    Signal(
                        name="dkim_pass",
                        severity=Severity.info,
                        weight=0.5,
                        evidence=(
                            f"DKIM pass with alignment "
                            f"(d={result.auth_result.dkim_domain}, s={result.auth_result.dkim_selector})"
                        ),
                        category="auth_benign",
                        signal_reduction=0.35,
                    )
                )

        ml_phish_prob = 0.0
        if result.content_result:
            probs = result.content_result.probabilities
            phishing_key = next((k for k in probs if str(k) == "phishing"), None)
            ml_phish_prob = float(probs.get(phishing_key, 0.0)) if phishing_key else 0.0
            all_signals.extend(result.content_result.signals)

        if result.domain_intel and hasattr(result.domain_intel, "signals"):
            all_signals.extend(result.domain_intel.signals)

        if result.url_results and hasattr(result.url_results, "signals"):
            all_signals.extend(result.url_results.signals)

        for ip_info in result.ip_intel:
            if ip_info.get("is_tor_exit"):
                all_signals.append(
                    Signal(
                        name="tor_exit",
                        severity=Severity.high,
                        weight=0.9,
                        evidence=f"Tor exit node detected: {ip_info.get('ip')}",
                        category="ip",
                    )
                )
            if ip_info.get("is_vpn_proxy"):
                all_signals.append(
                    Signal(
                        name="vpn_proxy",
                        severity=Severity.med,
                        weight=0.4,
                        evidence=f"VPN/proxy detected: {ip_info.get('ip')}",
                        category="ip",
                    )
                )
            if ip_info.get("is_cloud"):
                all_signals.append(
                    Signal(
                        name="cloud_hosting",
                        severity=Severity.info,
                        weight=0.1,
                        evidence=f"Cloud hosting: {ip_info.get('ip')} ({ip_info.get('asn_org', '')})",
                        category="ip",
                    )
                )

        origin_ip = _get_first_public_origin_ip(result.origin_hops)
        if origin_ip:
            esp_info = _check_esp_origin(origin_ip)
            if esp_info:
                all_signals.append(
                    Signal(
                        name="esp_detected",
                        severity=Severity.info,
                        weight=0.1,
                        evidence=(
                            f"Email sent via ESP: {esp_info.get('esp_name', 'unknown')} "
                            f"(IP: {origin_ip})"
                        ),
                        category="benign",
                        signal_reduction=0.05,
                    )
                )

        from_domain = (
            result.parsed.from_addr.split("@")[-1]
            if result.parsed.from_addr and "@" in result.parsed.from_addr
            else ""
        )
        reply_to_domain = (
            result.parsed.reply_to.split("@")[-1]
            if result.parsed.reply_to and "@" in result.parsed.reply_to
            else ""
        )

        result.verdict_result = compute_verdict(
            signals=all_signals,
            ml_phish_prob=ml_phish_prob,
            auth_result=result.auth_result,
            origin_hops=result.origin_hops,
            errors=result.errors,
            reply_to_domain=reply_to_domain,
            from_domain=from_domain,
        )
        result.all_signals = list(result.verdict_result.signals)
    except Exception as exc:
        result.errors.append(f"Scoring error: {exc}")
        result.verdict_result = compute_verdict([], 0.0, None, [], result.errors)

    # 11. Build IOC graph (in-memory)
    try:
        build_ioc_graph(
            parsed=result.parsed,
            origin_hops=result.origin_hops,
            ip_intel=result.ip_intel,
            url_results=result.url_results,
            domain_intel=result.domain_intel,
            verdict=result.verdict_result,
        )
    except Exception as exc:
        result.errors.append(f"Graph build error: {exc}")

    # 12. Persist
    snapshot = _build_summary_snapshot(result)
    try:
        with SessionLocal() as session:
            email = session.query(Email).filter_by(sha256=sha256).first()
            is_new = email is None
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
                    summary_json=snapshot,
                    received_at=_utc_now_naive(),
                    raw_path=str(evidence_path) if evidence_path else "",
                )
                session.add(email)
                session.flush()
            else:
                email.verdict = result.verdict_result.verdict
                email.risk_score = result.verdict_result.score
                email.confidence = result.verdict_result.confidence
                email.summary_json = snapshot

            _persist_hops(session, email.id, result.origin_hops)
            _persist_auth_result(session, email.id, result.auth_result)
            _persist_iocs(
                session,
                email.id,
                result.parsed,
                result.origin_hops,
                result.ip_intel,
                result.url_results,
                result.domain_intel,
            )
            session.flush()

            if not email.campaign_id:
                from .graph.campaigns import _find_existing_campaign_by_shared_ioc

                matched_campaign = _find_existing_campaign_by_shared_ioc(session, email)
                if matched_campaign:
                    email.campaign_id = matched_campaign.id
                    _propagate_campaign_association(session, email, matched_campaign.id)

            session.commit()
            result.campaign_id = email.campaign_id

            if is_new:
                write_audit_entry("ingest", sha256, "pipeline", db_session=session)
    except Exception as exc:
        result.errors.append(f"Persistence error: {exc}")

    return result


def recluster_emails_into_campaigns(session, batch_size: int = 100) -> None:
    """Re-cluster all emails into campaigns based on shared IOCs."""
    del batch_size
    from .graph.campaigns import find_campaigns

    session.query(Email).update({Email.campaign_id: None})
    session.query(Campaign).delete()
    session.commit()

    campaigns = find_campaigns(session_override=session)
    for campaign in campaigns:
        session.add(campaign)
        session.flush()
        email_ids = campaign.summary.get("email_ids", []) if isinstance(campaign.summary, dict) else []
        for node in email_ids:
            eid = node["email_id"] if isinstance(node, dict) and "email_id" in node else node
            email = session.query(Email).filter(Email.id == eid).first()
            if email:
                email.campaign_id = campaign.id
        session.commit()
