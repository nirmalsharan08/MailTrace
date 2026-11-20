"""GET /api/campaigns endpoints per CLAUDE.md section 9."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Campaign, Email, IOC, EmailIOC
from ..graph.builder import build_global_graph

router = APIRouter(prefix="/api", tags=["campaigns"])


@router.get("/campaigns", response_model=list[dict[str, Any]])
async def list_campaigns(db: Session = Depends(get_db)):
    """
    List all email campaigns.

    Each campaign groups emails that share IOCs or show TF-IDF similarity.
    """
    campaigns = db.query(Campaign).order_by(Campaign.created_at.desc()).all()

    results = []
    for campaign in campaigns:
        # Count emails in campaign
        email_count = db.query(Email).filter(Email.campaign_id == campaign.id).count()

        result = {
            "id": campaign.id,
            "name": campaign.name or f"Campaign-{campaign.id}",
            "created_at": campaign.created_at.isoformat() if campaign.created_at else None,
            "email_count": email_count,
            "summary": campaign.summary if isinstance(campaign.summary, dict) else {},
        }
        results.append(result)

    return results


@router.get("/campaigns/{campaign_id}", response_model=dict[str, Any])
async def get_campaign(campaign_id: int, db: Session = Depends(get_db)):
    """
    Get detailed information about a campaign.

    Returns:
    - Campaign metadata
    - Member emails
    - Shared IOCs
    - Graph data
    """
    campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()

    if not campaign:
        raise HTTPException(status_code=404, detail=f"Campaign not found: {campaign_id}")

    # Get member emails
    emails = db.query(Email).filter(Email.campaign_id == campaign_id).all()

    member_emails = []
    for email in emails:
        member_emails.append({
            "id": email.id,
            "sha256": email.sha256,
            "subject": email.subject,
            "from_addr": email.from_addr,
            "verdict": email.verdict,
            "risk_score": email.risk_score,
            "received_at": email.received_at.isoformat() if email.received_at else None,
        })

    # Build mini graph data
    shared_iocs = []
    all_ips = set()
    all_domains = set()

    for email in emails:
        if email.summary_json and isinstance(email.summary_json, dict):
            if email.summary_json.get("origin_hops"):
                for hop in email.summary_json["origin_hops"]:
                    if hop.get("from_ip"):
                        all_ips.add(hop["from_ip"])

    # Build minimal graph
    nodes = []
    edges = []

    # Campaign node
    nodes.append({
        "data": {
            "id": f"campaign-{campaign_id}",
            "label": campaign.name or f"Campaign-{campaign_id}",
            "type": "campaign",
            "risk": "aggregated",
        }
    })

    # Email nodes
    for email in emails:
        node_id = f"email-{email.id}"
        nodes.append({
            "data": {
                "id": node_id,
                "label": email.subject[:30] + "..." if len(email.subject) > 30 else email.subject,
                "type": "email",
                "risk": email.risk_score or 0,
            }
        })
        edges.append({
            "data": {
                "source": node_id,
                "target": f"campaign-{campaign_id}",
                "relation": "member_of",
            }
        })

    result = {
        "id": campaign.id,
        "name": campaign.name or f"Campaign-{campaign.id}",
        "created_at": campaign.created_at.isoformat() if campaign.created_at else None,
        "summary": campaign.summary if isinstance(campaign.summary, dict) else {},
        "member_count": len(member_emails),
        "members": member_emails,
        "shared_ips": list(all_ips),
        "shared_domains": list(all_domains),
        "graph": {
            "nodes": nodes,
            "edges": edges,
        },
    }

    return result


@router.get("/graph", response_model=dict[str, Any])
async def get_full_graph(campaign: int | None = Query(None, description="Filter by campaign ID"), db: Session = Depends(get_db)):
    """
    Get the full IOC graph for all analyzed emails.

    Returns Cytoscape.js JSON format with optional campaign filter.
    """
    # Build global graph from database records
    from ..graph.builder import build_global_graph

    return build_global_graph(db, campaign_filter=campaign)