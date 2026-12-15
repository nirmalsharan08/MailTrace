"""Mailbox IMAP and Google OAuth2 login + inbox scan endpoints."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field

from .. import config
from ..mailbox import (
    MailboxAuthError,
    MailboxConnectionError,
    MailboxError,
    create_google_auth_url,
    get_mailbox_session,
    get_scan_job,
    handle_google_oauth_callback,
    is_google_oauth_configured,
    logout_mailbox,
    resolve_imap_preset,
    start_mailbox_login_scan,
)

router = APIRouter(prefix="/api/mailbox", tags=["mailbox"])


class MailboxLoginScanRequest(BaseModel):
    email: str = Field(..., min_length=3)
    password: str = Field(..., min_length=1)
    imap_host: str | None = None
    imap_port: int | None = Field(None, ge=1, le=65535)
    folder: str = "INBOX"
    limit: int = Field(50, ge=1, le=100)
    replace_existing: bool = True
    live_checks: bool = True


@router.get("/providers", response_model=dict[str, Any])
async def mailbox_providers():
    """Report which mailbox login methods are available."""
    settings = config.get_settings()
    return {
        "imap": True,
        "google_oauth": is_google_oauth_configured(),
        "google_redirect_uri": settings.google_redirect_uri,
    }


@router.get("/preset", response_model=dict[str, Any])
async def get_imap_preset(email: str = Query(..., description="Email address to infer IMAP host")):
    """Auto-detect IMAP host and port for an email domain."""
    return resolve_imap_preset(email)


@router.get("/session", response_model=dict[str, Any])
async def mailbox_session():
    """Return current in-memory mailbox session status (never exposes credentials)."""
    return get_mailbox_session()


@router.post("/login-scan", response_model=dict[str, Any])
async def mailbox_login_scan(payload: MailboxLoginScanRequest):
    """Connect via IMAP, verify credentials, and start scanning top received emails."""
    try:
        job = start_mailbox_login_scan(
            email_addr=payload.email,
            password=payload.password,
            imap_host=payload.imap_host,
            imap_port=payload.imap_port,
            folder=payload.folder,
            limit=payload.limit,
            replace_existing=payload.replace_existing,
            live_checks=payload.live_checks,
        )
        return job.to_dict()
    except MailboxAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except MailboxConnectionError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except MailboxError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/google/login", response_model=dict[str, str])
async def google_oauth_login(
    replace_existing: bool = Query(True),
    live_checks: bool = Query(True),
    limit: int = Query(50, ge=1, le=100),
):
    """Generate Google OAuth2 consent URL for Gmail read-only scanning."""
    try:
        auth_url = create_google_auth_url(
            replace_existing=replace_existing,
            live_checks=live_checks,
            limit=limit,
        )
        return {"auth_url": auth_url}
    except MailboxError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/google/callback")
async def google_oauth_callback(
    code: str | None = Query(None),
    state: str | None = Query(None),
    error: str | None = Query(None),
):
    """Handle Google OAuth2 callback, start top-50 Gmail scan, and redirect to Dashboard."""
    settings = config.get_settings()
    frontend_base = settings.frontend_url.rstrip("/")

    if error:
        qs = urlencode({"oauth_error": f"Google sign-in cancelled or failed: {error}"})
        return RedirectResponse(url=f"{frontend_base}/#/dashboard?{qs}")

    if not code or not state:
        qs = urlencode({"oauth_error": "Missing authorization code or state from Google."})
        return RedirectResponse(url=f"{frontend_base}/#/dashboard?{qs}")

    try:
        job = handle_google_oauth_callback(code=code, state=state)
        qs = urlencode({"scan_job": job.job_id})
        return RedirectResponse(url=f"{frontend_base}/#/dashboard?{qs}")
    except Exception as exc:
        qs = urlencode({"oauth_error": str(exc)})
        return RedirectResponse(url=f"{frontend_base}/#/dashboard?{qs}")


@router.get("/scan/{job_id}", response_model=dict[str, Any])
async def mailbox_scan_status(job_id: str):
    """Get progress of a running or completed mailbox scan."""
    job = get_scan_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Scan job not found: {job_id}")
    return job


@router.post("/logout", response_model=dict[str, Any])
async def mailbox_logout():
    """Clear active mailbox session state."""
    return logout_mailbox()
