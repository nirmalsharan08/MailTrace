"""Report router for forensic PDF generation."""

import logging

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import AuditLog, Email

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["reports"])


@router.get("/emails/{email_id}/report.pdf", response_class=Response)
async def get_email_report(
    email_id: str,
    db: Session = Depends(get_db),
):
    """Generate a forensic PDF report for an email.

    Returns:
        PDF file download
    """
    # Query by ID or SHA-256 (same as cases.py)
    if email_id.isdigit():
        email = db.query(Email).filter(Email.id == int(email_id)).first()
    else:
        email = db.query(Email).filter(Email.sha256 == email_id).first()

    if not email:
        raise HTTPException(status_code=404, detail=f"Email not found: {email_id}")

    try:
        # Get email detail with analysis
        email_detail_json = email.summary_json if email.summary_json else {}

        # Reconstruct analysis response from stored data
        analysis_response = {
            "signals": email_detail_json.get("signals", []),
            "auth_result": email_detail_json.get("auth_results"),
            "hops": email_detail_json.get("hops", []),
            "ip_intel": email_detail_json.get("ip_intel", []),
            "domain_intel": email_detail_json.get("domain_intel", []),
            "url_results": email_detail_json.get("url_results", []),
            "attachments": email_detail_json.get("attachments", []),
            "parsed": email_detail_json.get("parsed", {}),
            "raw_headers": email_detail_json.get("raw_headers", ""),
            "ml_result": email_detail_json.get("ml_result", {}),
            "bec_patterns": email_detail_json.get("bec_patterns", []),
            "campaign_id": email_detail_json.get("campaign_id"),
        }

        # Get audit log for this email
        audit_entries = db.query(AuditLog).filter(
            AuditLog.email_id == email_id
        ).order_by(AuditLog.ts).all()

        audit_log = [
            {
                "id": entry.id,
                "ts": entry.ts,
                "actor": entry.actor,
                "action": entry.action,
                "email_id": entry.email_id,
                "prev_hash": entry.prev_hash,
                "entry_hash": entry.entry_hash,
            }
            for entry in audit_entries
        ]

        # Import here to avoid circular import
        from ..forensics.report import generate_pdf_report

        # Generate PDF
        pdf_bytes = generate_pdf_report(
            email_detail={
                "sha256": email.sha256,
                "id": str(email.id),
                "verdict": email.verdict or "unknown",
                "risk_score": email.risk_score or 0,
                "confidence": email.confidence or 0,
                "summary": email_detail_json.get("summary", "") if email.summary_json else "",
                "subject": email.subject or "",
                "from_addr": email.from_addr or "",
                "received_at": email.received_at or "",
                "campaign_id": str(email.campaign_id) if email.campaign_id else None,
            },
            analysis_response=analysis_response,
            audit_log=audit_log,
            sha256=email.sha256,
        )

        # Return as PDF response
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f"attachment; filename=forensic-report-{email_id[:8]}.pdf"
            },
        )

    except Exception as e:
        logger.exception("Failed to generate PDF report")
        raise HTTPException(status_code=500, detail=f"Failed to generate report: {str(e)}")
