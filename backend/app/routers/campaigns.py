"""Campaign and IOC graph endpoints per CLAUDE.md section 9."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..forensics import mask_email_address
from ..graph.builder import build_global_graph
from ..graph.campaigns import get_shared_iocs_for_campaign
from ..models import Campaign, Email
from ..utils.pii import maybe_mask_pii

router = APIRouter(prefix="/api", tags=["campaigns"])


@router.get("/campaigns", response_model=list[dict[str, Any]])
async def list_campaigns(db: Session = Depends(get_db)):
    """List all email campaigns with member counts."""
    campaigns = db.query(Campaign).order_by(Campaign.created_at.desc()).all()

    results = []
    for campaign in campaigns:
        email_count = db.query(Email).filter(Email.campaign_id == campaign.id).count()
        results.append({
            "id": campaign.id,
            "name": campaign.name or f"Campaign-{campaign.id}",
            "created_at": campaign.created_at.isoformat() if campaign.created_at else None,
            "email_count": email_count,
            "summary": campaign.summary if isinstance(campaign.summary, dict) else {},
        })
    return results


@router.get("/campaigns/{campaign_id}", response_model=dict[str, Any])
async def get_campaign(campaign_id: int, db: Session = Depends(get_db)):
    """Get detailed campaign info including members, shared IOCs, and mini graph."""
    campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail=f"Campaign not found: {campaign_id}")

    settings = get_settings()
    emails = db.query(Email).filter(Email.campaign_id == campaign_id).all()

    member_emails = []
    for email in emails:
        member_emails.append({
            "id": email.id,
            "sha256": email.sha256,
            "subject": maybe_mask_pii(email.subject) if settings.mask_pii else email.subject,
            "from_display": (
                maybe_mask_pii(email.from_display or email.from_addr)
                if settings.mask_pii
                else (email.from_display or email.from_addr)
            ),
            "from_addr": mask_email_address(email.from_addr) if email.from_addr else "",
            "verdict": email.verdict,
            "risk_score": email.risk_score,
            "received_at": email.received_at.isoformat() if email.received_at else None,
        })

    shared_iocs_by_type = get_shared_iocs_for_campaign(campaign_id, session=db)
    shared_ioc_items = [
        {"type": ioc_type.rstrip("s"), "value": value}
        for ioc_type, values in shared_iocs_by_type.items()
        for value in values
    ]
    mini_graph = build_global_graph(db, campaign_filter=campaign_id)

    return {
        "id": campaign.id,
        "name": campaign.name or f"Campaign-{campaign.id}",
        "created_at": campaign.created_at.isoformat() if campaign.created_at else None,
        "summary": campaign.summary if isinstance(campaign.summary, dict) else {},
        "member_count": len(member_emails),
        "members": member_emails,
        "emails": member_emails,
        "shared_ips": shared_iocs_by_type.get("ips", []),
        "shared_domains": shared_iocs_by_type.get("domains", []),
        "shared_iocs": shared_ioc_items,
        "shared_iocs_by_type": shared_iocs_by_type,
        "graph": mini_graph,
    }


@router.get("/graph", response_model=dict[str, Any])
async def get_full_graph(
    campaign: int | None = Query(None, description="Filter by campaign ID"),
    db: Session = Depends(get_db),
):
    """Get the IOC graph for analyzed emails (Cytoscape JSON)."""
    return build_global_graph(db, campaign_filter=campaign)
