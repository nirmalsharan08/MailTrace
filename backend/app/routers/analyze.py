"""POST /api/analyze endpoint per CLAUDE.md section 9."""
from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..forensics import write_audit_entry
from ..pipeline import run_pipeline

router = APIRouter(prefix="/api", tags=["analyze"])


@router.post("/analyze", response_model=dict[str, Any])
async def analyze_email(
    request: Request,
    db: Session = Depends(get_db),
):
    """
    Analyze a raw email (.eml) file.

    Accepts:
    - multipart/form-data with 'file' field containing the .eml file
    - application/json with {"raw_content": "..."} body
    - text/plain or text/email with raw email content as body

    Returns full analysis JSON with verdict, score, and reasons.
    """
    start_time = time.time()

    # Get raw email bytes from request
    raw_bytes: bytes | None = None

    # Check content type
    content_type = request.headers.get("content-type", "")

    # Get raw body
    try:
        body = await request.body()
    except Exception:
        body = b""

    # Handle multipart form data (file upload)
    if "multipart/form-data" in content_type:
        form = await request.form()
        file = form.get("file")
        if file is not None:
            raw_bytes = await file.read()
        else:
            # Check for raw_content field in form
            raw_content = form.get("raw_content")
            if raw_content is not None:
                if hasattr(raw_content, "read"):
                    raw_bytes = await raw_content.read()
                else:
                    raw_bytes = str(raw_content).encode("utf-8")

        if raw_bytes is not None:
            # Validate it's text or looks like an email
            try:
                raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                try:
                    decoded = raw_bytes.decode("latin-1")
                    raw_bytes = decoded.encode("utf-8")
                except Exception:
                    raise HTTPException(
                        status_code=400,
                        detail="Could not decode uploaded file as text"
                    )

    # Handle JSON body with raw_content key
    elif "application/json" in content_type:
        try:
            import json
            data = json.loads(body.decode("utf-8"))
            if isinstance(data, dict) and "raw_content" in data:
                raw_content = data["raw_content"]
                if raw_content is not None:
                    raw_bytes = str(raw_content).encode("utf-8")
            elif isinstance(data, str):
                # Raw string in JSON
                raw_bytes = data.encode("utf-8")
        except json.JSONDecodeError:
            pass

    # Handle text/plain or text/email bodies (raw email content)
    elif "text/plain" in content_type or "text/email" in content_type or (not raw_bytes and body):
        if body:
            try:
                raw_bytes = body.decode("utf-8").encode("utf-8")
            except UnicodeDecodeError:
                try:
                    raw_bytes = body.decode("latin-1").encode("utf-8")
                except Exception:
                    raise HTTPException(
                        status_code=400,
                        detail="Could not decode request body as text"
                    )

    # Handle raw body for non-form content types
    elif body:
        try:
            raw_bytes = body.decode("utf-8").encode("utf-8")
        except UnicodeDecodeError:
            try:
                raw_bytes = body.decode("latin-1").encode("utf-8")
            except Exception:
                raise HTTPException(
                    status_code=400,
                    detail="Could not decode request body as text"
                )

    if raw_bytes is None or len(raw_bytes) == 0:
        raise HTTPException(
            status_code=400,
            detail="Either 'file' upload or 'raw_content' body parameter required"
        )

    # Compute SHA-256
    import hashlib
    sha256 = hashlib.sha256(raw_bytes).hexdigest()

    try:
        # Run the full pipeline
        result = run_pipeline(raw_bytes)

        # Build response from pipeline results
        response = {
            "sha256": result.sha256,
            "verdict": result.verdict_result.verdict if result.verdict_result else "unknown",
            "score": result.verdict_result.score if result.verdict_result else 0.0,
            "confidence": result.verdict_result.confidence if result.verdict_result else 0.0,
            "origin_assessment": (
                result.verdict_result.origin_assessment if result.verdict_result else "unknown"
            ),
            "origin_confidence": result.verdict_result.origin_confidence if result.verdict_result else 0.0,
            "reasons": result.verdict_result.reasons if result.verdict_result else [],
            "parsed": result.parsed.model_dump() if result.parsed else None,
            "trace_confidence": result.trace_confidence if hasattr(result, "trace_confidence") else 0.5,
            "errors": result.errors,
            "processing_time_ms": int((time.time() - start_time) * 1000),
            "auth_result": result.auth_result if result.auth_result else {
                "spf": "none", "dkim": "none", "dmarc": "none",
                "spf_aligned": False, "dkim_aligned": False
            },
            "origin_hops": result.origin_hops if result.origin_hops else [],
            "ip_intel": result.ip_intel if result.ip_intel else [],
            "domain_intel": result.domain_intel if result.domain_intel else [],
            "url_results": result.url_results if result.url_results else [],
            "graph": None,
            "campaign_id": result.campaign_id,
        }

        # Add auth result details
        if result.auth_result:
            response["auth_result"] = {
                "spf": result.auth_result.spf,
                "dkim": result.auth_result.dkim,
                "dmarc": result.auth_result.dmarc,
                "spf_aligned": result.auth_result.spf_aligned,
                "dkim_aligned": result.auth_result.dkim_aligned,
                "spf_domain": result.auth_result.spf_domain,
                "dkim_domain": result.auth_result.dkim_domain,
                "dkim_selector": result.auth_result.dkim_selector,
                "dmarc_policy": result.auth_result.dmarc_policy,
                "dmarc_subdomain_policy": result.auth_result.dmarc_subdomain_policy,
                "dmarc_pct": result.auth_result.dmarc_pct,
                "details_json": (
                    result.auth_result.details_json
                    if hasattr(result.auth_result, "details_json")
                    else None
                ),
            }

        # Add hop details
        response["origin_hops"] = result.origin_hops if result.origin_hops else []

        # Add IP intel
        response["ip_intel"] = result.ip_intel if result.ip_intel else []

        # Add domain intel
        if result.domain_intel and hasattr(result.domain_intel, "details"):
            response["domain_intel"] = result.domain_intel.details
        elif result.domain_intel:
            response["domain_intel"] = result.domain_intel
        else:
            response["domain_intel"] = []

        # Add URL results
        if result.url_results and hasattr(result.url_results, "details"):
            response["url_results"] = result.url_results.details
        elif result.url_results:
            response["url_results"] = result.url_results
        else:
            response["url_results"] = []

        # Build graph
        try:
            from ..graph.builder import build_global_graph
            response["graph"] = build_global_graph(db_session=db, campaign_filter=None)
            response["campaign_id"] = getattr(result, "campaign_id", None)
        except Exception as e:
            response["graph_error"] = str(e)

        # Write audit entries
        write_audit_entry(
            action="analyze",
            email_id=sha256,
            actor="api",
            details={"verdict": response["verdict"], "score": response["score"]}
        )

        return response

    except Exception as e:
        import traceback
        error_details = traceback.format_exc()
        return JSONResponse(
            status_code=500,
            content={
                "error": "Analysis failed",
                "detail": str(e),
                "traceback": error_details if get_settings().debug else None,
            }
        )
