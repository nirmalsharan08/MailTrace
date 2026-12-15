"""Case, email detail, trace, stats, and audit endpoints per CLAUDE.md section 9."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, func
from sqlalchemy.orm import Session, joinedload

from ..config import get_settings
from ..db import get_db
from ..forensics import get_audit_entries, mask_email_address, verify_audit_chain
from ..models import AuthResult, Email, Hop
from ..utils.ip import is_private_ip
from ..utils.pii import maybe_mask_pii

router = APIRouter(prefix="/api", tags=["cases"])


def _find_email(db: Session, email_id: str) -> Email | None:
    if email_id.isdigit():
        return db.query(Email).filter(Email.id == int(email_id)).first()
    return db.query(Email).filter(Email.sha256 == email_id).first()


def _format_hop_from_orm(hop: Hop, snapshot_hop: dict[str, Any] | None = None) -> dict[str, Any]:
    geo = hop.geo_json or {}
    snap = snapshot_hop or {}
    lat = geo.get("location", {}).get("lat") if isinstance(geo.get("location"), dict) else geo.get("lat")
    lon = geo.get("location", {}).get("lon") if isinstance(geo.get("location"), dict) else geo.get("lon")

    return {
        "index": hop.index,
        "from_host": hop.from_host,
        "from_ip": hop.from_ip,
        "from_rdns": snap.get("from_rdns", ""),
        "by_host": hop.by_host,
        "protocol": snap.get("protocol", ""),
        "timestamp": hop.timestamp.isoformat() if hop.timestamp else snap.get("timestamp"),
        "timestamp_str": snap.get("timestamp_str", ""),
        "is_private": hop.is_private,
        "is_trusted": hop.is_trusted,
        "is_suspicious": bool(snap.get("is_suspicious", False)),
        "is_tor_exit": bool(geo.get("is_tor_exit", snap.get("is_tor_exit", False))),
        "is_vpn_proxy": bool(geo.get("is_vpn_proxy", snap.get("is_vpn_proxy", False))),
        "is_cloud": bool(geo.get("is_cloud", snap.get("is_cloud", False))),
        "geo_json": geo,
        "country": geo.get("country", ""),
        "region": geo.get("region", ""),
        "city": geo.get("city", ""),
        "lat": lat,
        "lon": lon,
        "asn": geo.get("asn", ""),
        "asn_org": geo.get("asn_org", ""),
        "isp": geo.get("isp", ""),
    }


@router.get("/emails", response_model=list[dict[str, Any]])
async def list_emails(
    verdict: str | None = Query(None, description="Filter by verdict"),
    min_score: float | None = Query(None, ge=0, le=100, description="Minimum risk score"),
    campaign_id: int | None = Query(None, description="Filter by campaign ID"),
    limit: int = Query(100, gt=0, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """List analyzed emails with optional filters."""
    query = db.query(Email).options(joinedload(Email.hops)).order_by(desc(Email.received_at))

    if verdict:
        query = query.filter(Email.verdict.startswith(verdict))
    if min_score is not None:
        query = query.filter(Email.risk_score >= min_score)
    if campaign_id is not None:
        query = query.filter(Email.campaign_id == campaign_id)

    settings = get_settings()
    results = []
    for email in query.offset(offset).limit(limit).all():
        sender_display = email.from_display or email.from_addr
        origin_country = None
        for hop in sorted(email.hops, key=lambda h: h.index or 0):
            if hop.from_ip and not is_private_ip(hop.from_ip) and hop.geo_json:
                c = hop.geo_json.get("country")
                if c and c not in ("Unknown", ""):
                    origin_country = c
                    break

        entry: dict[str, Any] = {
            "id": email.id,
            "sha256": email.sha256,
            "received_at": email.received_at.isoformat() if email.received_at else None,
            "subject": maybe_mask_pii(email.subject) if settings.mask_pii else email.subject,
            "from_display": maybe_mask_pii(sender_display) if settings.mask_pii else sender_display,
            "from_addr": mask_email_address(email.from_addr) if email.from_addr else "",
            "return_path": mask_email_address(email.return_path) if email.return_path else "",
            "reply_to": mask_email_address(email.reply_to) if email.reply_to else "",
            "message_id": email.message_id,
            "verdict": email.verdict,
            "risk_score": email.risk_score,
            "confidence": email.confidence,
            "campaign_id": email.campaign_id,
            "origin_country": origin_country,
        }
        if email.summary_json:
            entry["summary"] = email.summary_json
        results.append(entry)

    return results


@router.get("/emails/{email_id}", response_model=dict[str, Any])
async def get_email(email_id: str, db: Session = Depends(get_db)):
    """Get full forensic details for a specific email by ID or SHA-256."""
    email = _find_email(db, email_id)
    if not email:
        raise HTTPException(status_code=404, detail=f"Email not found: {email_id}")

    settings = get_settings()
    summary = email.summary_json if isinstance(email.summary_json, dict) else {}
    snap_hops = summary.get("origin_hops", [])

    hops = db.query(Hop).filter(Hop.email_id == email.id).order_by(Hop.index).all()
    hops_data = [
        _format_hop_from_orm(hop, snap_hops[i] if i < len(snap_hops) else None)
        for i, hop in enumerate(hops)
    ]

    auth = db.query(AuthResult).filter(AuthResult.email_id == email.id).first()
    auth_data = None
    if auth:
        auth_data = {
            "spf": auth.spf,
            "dkim": auth.dkim,
            "dmarc": auth.dmarc,
            "spf_aligned": auth.spf_aligned,
            "dkim_aligned": auth.dkim_aligned,
            "spf_domain": auth.spf_domain,
            "dkim_domain": auth.dkim_domain,
            "dkim_selector": auth.dkim_selector,
            "dmarc_policy": auth.dmarc_policy,
            "dmarc_subdomain_policy": auth.dmarc_subdomain_policy,
            "dmarc_pct": auth.dmarc_pct,
            "details_json": auth.details_json,
            "flags": auth.flags,
        }

    parsed_snap = summary.get("parsed") if isinstance(summary.get("parsed"), dict) else {}
    reasons = summary.get("reasons", [])
    signals = summary.get("signals", [])

    if settings.mask_pii:
        reasons = [maybe_mask_pii(r) for r in reasons]
        signals = [
            {**s, "evidence": maybe_mask_pii(s.get("evidence", ""))}
            for s in signals
            if isinstance(s, dict)
        ]

    return {
        "id": email.id,
        "sha256": email.sha256,
        "received_at": email.received_at.isoformat() if email.received_at else None,
        "subject": maybe_mask_pii(email.subject) if settings.mask_pii else email.subject,
        "from_display": (
            maybe_mask_pii(email.from_display or email.from_addr)
            if settings.mask_pii
            else (email.from_display or email.from_addr)
        ),
        "from_addr": mask_email_address(email.from_addr) if email.from_addr else "",
        "return_path": mask_email_address(email.return_path) if email.return_path else "",
        "reply_to": mask_email_address(email.reply_to) if email.reply_to else "",
        "message_id": email.message_id,
        "to": maybe_mask_pii(parsed_snap.get("to", "")) if settings.mask_pii else parsed_snap.get("to", ""),
        "cc": maybe_mask_pii(parsed_snap.get("cc", "")) if settings.mask_pii else parsed_snap.get("cc", ""),
        "raw_path": email.raw_path,
        "verdict": email.verdict,
        "risk_score": email.risk_score,
        "confidence": email.confidence,
        "campaign_id": email.campaign_id,
        "hops": hops_data,
        "auth": auth_data,
        "summary": summary,
        "trace_confidence": summary.get("trace_confidence", 0.5),
        "origin_assessment": summary.get("origin_assessment", "unknown"),
        "origin_confidence": summary.get("origin_confidence", 0),
        "reasons": reasons,
        "signals": signals,
        "ip_intel": summary.get("ip_intel", []),
        "domain_intel": summary.get("domain_intel", []),
        "url_results": summary.get("url_results", []),
        "attachments": summary.get("attachments", []),
        "ml_result": summary.get("ml_result"),
        "bec_patterns": summary.get("bec_patterns", []),
        "verified_region": summary.get("verified_region", []),
        "claimed_region": summary.get("claimed_region", []),
        "raw_headers": summary.get("raw_headers", ""),
    }


@router.get("/emails/{email_id}/trace", response_model=dict[str, Any])
async def get_email_trace(email_id: str, db: Session = Depends(get_db)):
    """Get trace information for an email (hops + geo data)."""
    email = _find_email(db, email_id)
    if not email:
        raise HTTPException(status_code=404, detail=f"Email not found: {email_id}")

    summary = email.summary_json if isinstance(email.summary_json, dict) else {}
    snap_hops = summary.get("origin_hops", [])
    hops = db.query(Hop).filter(Hop.email_id == email.id).order_by(Hop.index).all()

    return {
        "sha256": email.sha256,
        "subject": email.subject,
        "hops": [
            _format_hop_from_orm(hop, snap_hops[i] if i < len(snap_hops) else None)
            for i, hop in enumerate(hops)
        ],
        "ip_intel": summary.get("ip_intel", []),
        "trace_confidence": summary.get("trace_confidence", 0.5),
        "origin_assessment": summary.get("origin_assessment", "unknown"),
        "verified_region": summary.get("verified_region", []),
        "claimed_region": summary.get("claimed_region", []),
    }


@router.get("/stats", response_model=dict[str, Any])
async def get_stats(db: Session = Depends(get_db)):
    """Get dashboard statistics."""
    stats: dict[str, Any] = {
        "total_emails": db.query(func.count(Email.id)).scalar() or 0,
        "verdict_counts": {
            "legitimate": 0,
            "suspicious": 0,
            "likely phishing": 0,
            "high-risk": 0,
        },
        "top_countries": [],
        "top_asns": [],
        "timeline": [],
    }

    countries: dict[str, int] = {}
    asns: dict[str, int] = {}
    timeline: dict[str, int] = {}

    emails = db.query(Email).options(joinedload(Email.hops)).all()
    for email in emails:
        score = email.risk_score if email.risk_score is not None else 0.0
        if score <= 24:
            stats["verdict_counts"]["legitimate"] += 1
        elif score <= 49:
            stats["verdict_counts"]["suspicious"] += 1
        elif score <= 74:
            stats["verdict_counts"]["likely phishing"] += 1
        else:
            stats["verdict_counts"]["high-risk"] += 1

        if email.received_at:
            day = email.received_at.strftime("%Y-%m-%d")
            timeline[day] = timeline.get(day, 0) + 1

        ordered_hops = sorted(email.hops, key=lambda h: h.index or 0)
        origin_geo = None
        for hop in ordered_hops:
            if hop.from_ip and not is_private_ip(hop.from_ip) and hop.geo_json:
                origin_geo = hop.geo_json
                break

        if origin_geo:
            country = origin_geo.get("country")
            if country and country not in ("Unknown", ""):
                countries[country] = countries.get(country, 0) + 1
            asn = origin_geo.get("asn")
            asn_org = origin_geo.get("asn_org")
            if asn or asn_org:
                key = f"{asn or 'Unknown'} ({asn_org or 'Unknown'})"
                asns[key] = asns.get(key, 0) + 1

    stats["top_countries"] = [
        {"country": c, "count": n}
        for c, n in sorted(countries.items(), key=lambda x: x[1], reverse=True)[:10]
    ]
    stats["top_asns"] = [
        {"asn": a, "count": n}
        for a, n in sorted(asns.items(), key=lambda x: x[1], reverse=True)[:10]
    ]
    stats["timeline"] = [
        {"date": d, "count": n}
        for d, n in sorted(timeline.items(), key=lambda x: x[0])[-30:]
    ]

    return stats


@router.get("/audit/verify", response_model=dict[str, Any])
async def verify_audit(db: Session = Depends(get_db)):
    """Verify the integrity of the audit log chain."""
    result = verify_audit_chain(db_session=db)
    return {
        **result,
        "entries_checked": result.get("total_entries", 0),
        "error": None if result.get("valid") else result.get("message"),
    }


@router.get("/audit", response_model=list[dict[str, Any]])
async def list_audit_entries(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    """Get hash-chained audit log entries."""
    return get_audit_entries(skip=skip, limit=limit, db_session=db)
