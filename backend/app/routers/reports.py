"""Report router for forensic PDF generation."""
from __future__ import annotations

import logging
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..forensics import mask_email_address
from ..forensics.report import generate_pdf_report
from ..models import AuditLog, AuthResult, Email, Hop
from ..utils.pii import maybe_mask_pii

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["reports"])


@router.get("/emails/{email_id}/report.pdf", response_class=Response)
async def get_email_report(
    email_id: str,
    db: Session = Depends(get_db),
):
    """Generate a forensic PDF report for an email."""
    if email_id.isdigit():
        email = db.query(Email).filter(Email.id == int(email_id)).first()
    else:
        email = db.query(Email).filter(Email.sha256 == email_id).first()

    if not email:
        raise HTTPException(status_code=404, detail=f"Email not found: {email_id}")

    try:
        settings = get_settings()
        summary = email.summary_json if isinstance(email.summary_json, dict) else {}

        # Prefer stored hops from summary_json, fall back to Hop table
        hops = summary.get("origin_hops") or []
        if not hops:
            orm_hops = db.query(Hop).filter(Hop.email_id == email.id).order_by(Hop.index).all()
            hops = [
                {
                    "index": h.index,
                    "from_host": h.from_host,
                    "from_ip": h.from_ip,
                    "by_host": h.by_host,
                    "timestamp": h.timestamp.isoformat() if h.timestamp else "N/A",
                    "is_private": h.is_private,
                    "is_trusted": h.is_trusted,
                    "geo": h.geo_json or {},
                }
                for h in orm_hops
            ]

        auth = db.query(AuthResult).filter(AuthResult.email_id == email.id).first()
        auth_dict = (
            {
                "spf": auth.spf,
                "dkim": auth.dkim,
                "dmarc": auth.dmarc,
                "spf_aligned": auth.spf_aligned,
                "dkim_aligned": auth.dkim_aligned,
                "spf_domain": auth.spf_domain,
                "dkim_domain": auth.dkim_domain,
                "dmarc_policy": auth.dmarc_policy,
            }
            if auth
            else summary.get("auth_results")
        )

        raw_headers = summary.get("raw_headers", "")
        if not raw_headers and email.raw_path and Path(email.raw_path).exists():
            raw_text = Path(email.raw_path).read_text(encoding="utf-8", errors="replace")
            raw_headers = raw_text.split("\n\n", 1)[0]

        parsed_snap = summary.get("parsed") if isinstance(summary.get("parsed"), dict) else {}
        parsed_for_pdf = {
            "return_path": (
                mask_email_address(email.return_path)
                if settings.mask_pii and email.return_path
                else (email.return_path or parsed_snap.get("return_path") or "N/A")
            ),
            "reply_to": (
                mask_email_address(email.reply_to)
                if settings.mask_pii and email.reply_to
                else (email.reply_to or parsed_snap.get("reply_to") or "Not set")
            ),
            "message_id": email.message_id or "N/A",
        }

        signals = summary.get("signals", [])
        if settings.mask_pii:
            signals = [
                {**s, "evidence": maybe_mask_pii(s.get("evidence", ""))}
                for s in signals
                if isinstance(s, dict)
            ]

        analysis_response = {
            "signals": signals,
            "auth_result": auth_dict,
            "hops": hops,
            "ip_intel": summary.get("ip_intel", []),
            "domain_intel": summary.get("domain_intel", []),
            "url_results": summary.get("url_results", []),
            "attachments": summary.get("attachments", []),
            "parsed": parsed_for_pdf,
            "raw_headers": maybe_mask_pii(raw_headers) if settings.mask_pii else raw_headers,
            "ml_result": summary.get("ml_result", {}),
            "bec_patterns": summary.get("bec_patterns", []),
            "campaign_id": email.campaign_id,
        }

        audit_entries = (
            db.query(AuditLog)
            .filter(AuditLog.email_id == email.sha256)
            .order_by(AuditLog.id)
            .all()
        )
        audit_log = [
            {
                "id": entry.id,
                "ts": entry.ts.isoformat() if hasattr(entry.ts, "isoformat") else str(entry.ts),
                "actor": entry.actor,
                "action": entry.action,
                "email_id": entry.email_id,
                "prev_hash": entry.prev_hash,
                "entry_hash": entry.entry_hash,
            }
            for entry in audit_entries
        ]

        reasons = summary.get("reasons", [])
        summary_text = "; ".join(reasons[:3]) if reasons else ""
        if settings.mask_pii and summary_text:
            summary_text = maybe_mask_pii(summary_text) or ""

        pdf_bytes = generate_pdf_report(
            email_detail={
                "sha256": email.sha256,
                "id": str(email.id),
                "verdict": email.verdict or "unknown",
                "risk_score": round(email.risk_score or 0, 1),
                "confidence": email.confidence or 0,
                "summary": summary_text,
                "subject": (
                    maybe_mask_pii(email.subject)
                    if settings.mask_pii and email.subject
                    else (email.subject or "")
                ),
                "from_addr": (
                    mask_email_address(email.from_addr)
                    if settings.mask_pii and email.from_addr
                    else (email.from_addr or "")
                ),
                "received_at": email.received_at.isoformat() if email.received_at else "",
                "campaign_id": str(email.campaign_id) if email.campaign_id else None,
            },
            analysis_response=analysis_response,
            audit_log=audit_log,
            sha256=email.sha256,
        )

        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f"attachment; filename=forensic-report-{email.sha256[:12]}.pdf"
            },
        )

    except Exception as exc:
        logger.exception("Failed to generate PDF report")
        raise HTTPException(status_code=500, detail=f"Failed to generate report: {exc}") from exc
