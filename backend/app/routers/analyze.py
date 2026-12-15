"""POST /api/analyze endpoint per CLAUDE.md section 9."""
from __future__ import annotations

import hashlib
import json
import time
import traceback
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..forensics import write_audit_entry
from ..graph.builder import build_global_graph
from ..pipeline import _serialize_hops, run_pipeline

router = APIRouter(prefix="/api", tags=["analyze"])


def _decode_bytes(raw: bytes) -> bytes:
    try:
        raw.decode("utf-8")
        return raw
    except UnicodeDecodeError:
        try:
            return raw.decode("latin-1").encode("utf-8")
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Could not decode email bytes as text") from exc


@router.post("/analyze", response_model=dict[str, Any])
async def analyze_email(
    request: Request,
    db: Session = Depends(get_db),
):
    """Analyze a raw email (.eml) file or raw email content."""
    start_time = time.time()
    raw_bytes: bytes | None = None
    content_type = request.headers.get("content-type", "")

    try:
        body = await request.body()
    except Exception:
        body = b""

    if "multipart/form-data" in content_type:
        form = await request.form()
        file = form.get("file")
        if file is not None:
            raw_bytes = _decode_bytes(await file.read())
        else:
            raw_content = form.get("raw_content")
            if raw_content is not None:
                raw_bytes = (
                    _decode_bytes(await raw_content.read())
                    if hasattr(raw_content, "read")
                    else str(raw_content).encode("utf-8")
                )
    elif "application/json" in content_type:
        try:
            data = json.loads(body.decode("utf-8"))
            if isinstance(data, dict) and data.get("raw_content") is not None:
                raw_bytes = str(data["raw_content"]).encode("utf-8")
            elif isinstance(data, str):
                raw_bytes = data.encode("utf-8")
        except json.JSONDecodeError:
            pass
    elif body:
        raw_bytes = _decode_bytes(body)

    if not raw_bytes:
        raise HTTPException(
            status_code=400,
            detail="Either 'file' upload or 'raw_content' body parameter required",
        )

    sha256 = hashlib.sha256(raw_bytes).hexdigest()

    try:
        result = run_pipeline(raw_bytes)

        auth_dict: dict[str, Any] = {
            "spf": "none",
            "dkim": "none",
            "dmarc": "none",
            "spf_aligned": False,
            "dkim_aligned": False,
        }
        if result.auth_result:
            auth_dict = {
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
                "details_json": getattr(result.auth_result, "details", None),
            }

        domain_intel_list = (
            (result.domain_intel.details or {}).get("domains", [])
            if result.domain_intel and hasattr(result.domain_intel, "details")
            else []
        )
        url_list = (
            (result.url_results.details or {}).get("links", [])
            if result.url_results and hasattr(result.url_results, "details")
            else []
        )
        att_list = (
            (result.url_results.details or {}).get("attachments", [])
            if result.url_results and hasattr(result.url_results, "details")
            else []
        )
        ml_result = (
            {
                "label": result.content_result.label,
                "probabilities": result.content_result.probabilities,
                "top_terms": result.content_result.top_terms,
            }
            if result.content_result
            else None
        )
        bec_patterns = result.content_result.bec_patterns if result.content_result else []

        response: dict[str, Any] = {
            "sha256": result.sha256,
            "verdict": result.verdict_result.verdict if result.verdict_result else "unknown",
            "score": result.verdict_result.score if result.verdict_result else 0.0,
            "confidence": result.verdict_result.confidence if result.verdict_result else 0.0,
            "origin_assessment": (
                result.verdict_result.origin_assessment if result.verdict_result else "unknown"
            ),
            "origin_confidence": result.verdict_result.origin_confidence if result.verdict_result else 0.0,
            "reasons": result.verdict_result.reasons if result.verdict_result else [],
            "signals": [s.model_dump(mode="json") for s in result.all_signals],
            "parsed": result.parsed.model_dump() if result.parsed else None,
            "trace_confidence": result.trace_confidence,
            "errors": result.errors,
            "processing_time_ms": int((time.time() - start_time) * 1000),
            "auth_result": auth_dict,
            "origin_hops": _serialize_hops(result.origin_hops),
            "ip_intel": result.ip_intel or [],
            "domain_intel": domain_intel_list,
            "url_results": url_list,
            "attachments": att_list,
            "ml_result": ml_result,
            "bec_patterns": bec_patterns,
            "graph": None,
            "campaign_id": result.campaign_id,
        }

        try:
            response["graph"] = build_global_graph(db_session=db, campaign_filter=None)
        except Exception as exc:
            response["graph_error"] = str(exc)

        write_audit_entry(
            action="analyze",
            email_id=sha256,
            actor="api",
            details={"verdict": response["verdict"], "score": response["score"]},
            db_session=db,
        )

        return response

    except Exception as exc:
        return JSONResponse(
            status_code=500,
            content={
                "error": "Analysis failed",
                "detail": str(exc),
                "traceback": traceback.format_exc() if get_settings().debug else None,
            },
        )
