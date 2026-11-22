"""GET /api/emails, /api/emails/{id}, /api/emails/{id}/trace endpoints per CLAUDE.md section 9."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..forensics import get_audit_entries, mask_email_address, verify_audit_chain
from ..models import AuthResult, Email, Hop

router = APIRouter(prefix="/api", tags=["cases"])


@router.get("/emails", response_model=list[dict[str, Any]])
async def list_emails(
    verdict: str | None = Query(None, description="Filter by verdict"),
    min_score: float | None = Query(None, ge=0, le=100, description="Minimum risk score"),
    campaign_id: int | None = Query(None, description="Filter by campaign ID"),
    limit: int = Query(100, gt=0, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """
    List analyzed emails with filters.

    Filters:
    - verdict: legitimate, suspicious, likely phishing, high-risk
    - min_score: minimum risk score (0-100)
    - campaign_id: filter by campaign
    - limit/offset: pagination
    """
    query = db.query(Email).order_by(desc(Email.received_at))

    if verdict:
        # Support searching for compound verdicts
        query = query.filter(Email.verdict.startswith(verdict))

    if min_score is not None:
        query = query.filter(Email.risk_score >= min_score)

    if campaign_id is not None:
        query = query.filter(Email.campaign_id == campaign_id)

    query = query.offset(offset).limit(limit)

    results = []
    for email in query.all():
        settings = get_settings()
        # Use from_display if available, otherwise fall back to from_addr
        sender_display = email.from_display or email.from_addr
        entry = {
            "id": email.id,
            "sha256": email.sha256,
            "received_at": email.received_at.isoformat() if email.received_at else None,
            "subject": email.subject,
            "from_display": (
                mask_email_address(sender_display) if settings.mask_pii else sender_display
            ),
            "from_addr": (
                mask_email_address(email.from_addr) if settings.mask_pii else email.from_addr
            ),
            "return_path": email.return_path,
            "reply_to": mask_email_address(email.reply_to) if settings.mask_pii else email.reply_to,
            "message_id": email.message_id,
            "verdict": email.verdict,
            "risk_score": email.risk_score,
            "confidence": email.confidence,
            "campaign_id": email.campaign_id,
        }
        if email.summary_json:
            entry["summary"] = email.summary_json
        results.append(entry)

    return results


@router.get("/emails/{email_id}", response_model=dict[str, Any])
async def get_email(
    email_id: str,
    db: Session = Depends(get_db),
):
    """
    Get full details for a specific email.

    email_id can be either:
    - integer ID from the database
    - SHA-256 hash of the email content
    """
    settings = get_settings()

    # Query by ID or SHA-256
    if email_id.isdigit():
        email = db.query(Email).filter(Email.id == int(email_id)).first()
    else:
        email = db.query(Email).filter(Email.sha256 == email_id).first()

    if not email:
        raise HTTPException(status_code=404, detail=f"Email not found: {email_id}")

    # Get hops
    hops = db.query(Hop).filter(Hop.email_id == email.id).order_by(Hop.index).all()
    hops_data = []
    for hop in hops:
        hops_data.append({
            "index": hop.index,
            "from_host": hop.from_host,
            "from_ip": hop.from_ip,
            "by_host": hop.by_host,
            "timestamp": hop.timestamp.isoformat() if hop.timestamp else None,
            "is_private": hop.is_private,
            "is_trusted": hop.is_trusted,
            "geo_json": hop.geo_json,
        })

    # Get auth result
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

    # Load summary from JSON
    summary = {}
    if email.summary_json:
        summary = email.summary_json if isinstance(email.summary_json, dict) else email.summary_json

    result = {
        "id": email.id,
        "sha256": email.sha256,
        "received_at": email.received_at.isoformat() if email.received_at else None,
        "subject": email.subject,
        "from_display": mask_email_address(email.from_display) if settings.mask_pii else (email.from_display or email.from_addr),
        "from_addr": mask_email_address(email.from_addr) if settings.mask_pii else email.from_addr,
        "return_path": email.return_path,
        "reply_to": mask_email_address(email.reply_to) if settings.mask_pii else email.reply_to,
        "message_id": email.message_id,
        "to": email.to if hasattr(email, 'to') else "",
        "cc": email.cc if hasattr(email, 'cc') else "",
        "raw_path": email.raw_path,
        "verdict": email.verdict,
        "risk_score": email.risk_score,
        "confidence": email.confidence,
        "campaign_id": email.campaign_id,
        "hops": hops_data,
        "auth": auth_data,
        "summary": summary,
        "trace_confidence": summary.get("trace_confidence", 0.5) if isinstance(summary, dict) else 0.5,
        "origin_assessment": (
                summary.get("origin_assessment", "unknown")
                if isinstance(summary, dict)
                else "unknown"
            ),
        "origin_confidence": summary.get("origin_confidence", 0) if isinstance(summary, dict) else 0,
        "reasons": summary.get("reasons", []) if isinstance(summary, dict) else [],
    }

    return result


@router.get("/emails/{email_id}/trace", response_model=dict[str, Any])
async def get_email_trace(
    email_id: str,
    db: Session = Depends(get_db),
):
    """
    Get trace information for an email (hops + geo data).

    Returns the Received chain with geographic information for the map visualization.
    """
    # Query by ID or SHA-256
    if email_id.isdigit():
        email = db.query(Email).filter(Email.id == int(email_id)).first()
    else:
        email = db.query(Email).filter(Email.sha256 == email_id).first()

    if not email:
        raise HTTPException(status_code=404, detail=f"Email not found: {email_id}")

    # Get hops with geo info
    hops = db.query(Hop).filter(Hop.email_id == email.id).order_by(Hop.index).all()

    trace = {
        "sha256": email.sha256,
        "subject": email.subject,
        "hops": [],
    }

    for hop in hops:
        hop_data = {
            "index": hop.index,
            "from_host": hop.from_host,
            "from_ip": hop.from_ip,
            "by_host": hop.by_host,
            "timestamp": hop.timestamp.isoformat() if hop.timestamp else None,
            "is_private": hop.is_private,
            "is_trusted": hop.is_trusted,
            "geo_json": hop.geo_json or {},
        }

        # Parse geo data if available
        if hop.geo_json:
            geo = hop.geo_json
            hop_data.update({
                "country": geo.get("country", ""),
                "region": geo.get("region", ""),
                "city": geo.get("city", ""),
                "lat": geo.get("location", {}).get("lat", 0) if isinstance(geo.get("location"), dict) else geo.get("lat", 0),
                "lon": geo.get("location", {}).get("lon", 0) if isinstance(geo.get("location"), dict) else geo.get("lon", 0),
                "asn": geo.get("asn", ""),
                "asn_org": geo.get("asn_org", ""),
                "isp": geo.get("isp", ""),
            })

        trace["hops"].append(hop_data)

    # Load trace confidence from summary
    if email.summary_json and isinstance(email.summary_json, dict):
        trace["trace_confidence"] = email.summary_json.get("trace_confidence", 0.5)
        trace["origin_assessment"] = email.summary_json.get("origin_assessment", "unknown")
        trace["verified_region"] = email.summary_json.get("verified_region", [])
        trace["claimed_region"] = email.summary_json.get("claimed_region", [])

    return trace


@router.get("/stats", response_model=dict[str, Any])
async def get_stats(db: Session = Depends(get_db)):
    """
    Get dashboard statistics.

    Returns:
    - verdict counts (bucketed by band)
    - top origin countries
    - top ASNs
    - timeline of emails per day
    """

    # Verdict counts - bucketed by band: legitimate (0-24), suspicious (25-49),
    # likely phishing (50-74), high-risk (75-100)
    stats = {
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

    # Count by risk score thresholds
    counts = db.query(Email.risk_score).all()
    for (score,) in counts:
        if score <= 24:
            stats["verdict_counts"]["legitimate"] += 1
        elif score <= 49:
            stats["verdict_counts"]["suspicious"] += 1
        elif score <= 74:
            stats["verdict_counts"]["likely phishing"] += 1
        else:
            stats["verdict_counts"]["high-risk"] += 1

    # Top countries from hops (earliest public hop)
    # Get all emails, then find earliest public hop for each
    countries = {}
    asns = {}

    # Import the is_private_ip function to use the same logic as ipintel module
    from ..analyzers.ipintel import is_private_ip

    # We want the origin IP for each email.
    # Logic: earliest public hop.
    for email in db.query(Email).all():
        hops = db.query(Hop).filter(Hop.email_id == email.id).order_by(Hop.index).all()
        # Find first public (= non-private) ip, then get its geo info
        origin_geo = None
        for hop in hops:
            ip = hop.from_ip
            if ip and not is_private_ip(ip):
                if hop.geo_json:
                    origin_geo = hop.geo_json
                    break

        if origin_geo:
            country = origin_geo.get("country")
            # Skip null/empty country values
            if country and country not in (None, "Unknown", ""):
                countries[country] = countries.get(country, 0) + 1

            asn = origin_geo.get("asn") or origin_geo.get("asn_org")
            asn_org = origin_geo.get("asn_org", "")
            if not asn:
                asn = "Unknown"
            if not asn_org:
                asn_org = "Unknown"
            key = f"{asn} ({asn_org})" if asn != "Unknown" else "Unknown"
            if key != "Unknown":
                asns[key] = asns.get(key, 0) + 1

    sorted_countries = sorted(countries.items(), key=lambda x: x[1], reverse=True)[:10]
    stats["top_countries"] = [{"country": c, "count": n} for c, n in sorted_countries]

    sorted_asns = sorted(asns.items(), key=lambda x: x[1], reverse=True)[:10]
    stats["top_asns"] = [{"asn": a, "count": n} for a, n in sorted_asns]

    # Timeline of emails per day
    timeline = {}
    for email in db.query(Email).filter(Email.received_at != None).all():  # noqa: E711
        day = email.received_at.strftime("%Y-%m-%d") if email.received_at else "unknown"
        timeline[day] = timeline.get(day, 0) + 1

    sorted_timeline = sorted(timeline.items(), key=lambda x: x[0])[-30:]  # Last 30 days
    stats["timeline"] = [{"date": d, "count": n} for d, n in sorted_timeline]

    return stats


@router.get("/audit/verify", response_model=dict[str, Any])
async def verify_audit():
    """
    Verify the integrity of the audit log chain.

    Returns verification status with any tampering alerts.
    """
    result = verify_audit_chain()
    return result


@router.get("/audit", response_model=list[dict[str, Any]])
async def list_audit_entries(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    """
    Get audit log entries.

    Returns list of hash-chained audit entries.
    """
    entries = get_audit_entries(skip=skip, limit=limit)
    return entries
