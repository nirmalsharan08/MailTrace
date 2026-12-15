"""IMAP mailbox connection and batch scanning service."""
from __future__ import annotations

import base64
import imaplib
import logging
import secrets
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import requests

from . import config
from .analyzers import auth as auth_mod
from .analyzers import domainintel as domain_mod
from .analyzers import ipintel as ipintel_mod
from .db import SessionLocal
from .forensics.custody import write_audit_entry
from .models import IOC, AuthResult, Campaign, Email, EmailIOC, Hop
from .pipeline import run_pipeline

logger = logging.getLogger(__name__)

IMAP_PRESETS: dict[str, tuple[str, int, str]] = {
    "gmail.com": ("imap.gmail.com", 993, "Gmail (App Password required)"),
    "googlemail.com": ("imap.gmail.com", 993, "Gmail (App Password required)"),
    "outlook.com": ("outlook.office365.com", 993, "Outlook / Microsoft 365"),
    "hotmail.com": ("outlook.office365.com", 993, "Outlook / Hotmail"),
    "live.com": ("outlook.office365.com", 993, "Outlook / Live"),
    "office365.com": ("outlook.office365.com", 993, "Microsoft 365"),
    "yahoo.com": ("imap.mail.yahoo.com", 993, "Yahoo Mail (App Password required)"),
    "yahoo.co.in": ("imap.mail.yahoo.com", 993, "Yahoo India (App Password required)"),
    "icloud.com": ("imap.mail.me.com", 993, "iCloud Mail (App-Specific Password)"),
    "me.com": ("imap.mail.me.com", 993, "iCloud Mail (App-Specific Password)"),
    "mac.com": ("imap.mail.me.com", 993, "iCloud Mail (App-Specific Password)"),
    "zoho.com": ("imap.zoho.com", 993, "Zoho Mail"),
    "zoho.in": ("imap.zoho.in", 993, "Zoho India"),
    "fastmail.com": ("imap.fastmail.com", 993, "Fastmail"),
    "aol.com": ("imap.aol.com", 993, "AOL Mail"),
    "gmx.com": ("imap.gmx.com", 993, "GMX Mail"),
    "yandex.com": ("imap.yandex.com", 993, "Yandex Mail"),
}


class MailboxError(Exception):
    """Base mailbox error."""


class MailboxAuthError(MailboxError):
    """Authentication rejected by IMAP server."""


class MailboxConnectionError(MailboxError):
    """Network/TLS failure connecting to IMAP server."""


@dataclass
class ScanJobState:
    job_id: str
    email: str
    imap_host: str
    folder: str
    total: int
    status: str = "running"  # running | completed | failed
    processed: int = 0
    succeeded: int = 0
    failed: int = 0
    current_subject: str = ""
    errors: list[str] = field(default_factory=list)
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    finished_at: str | None = None
    verdict_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "email": self.email,
            "imap_host": self.imap_host,
            "folder": self.folder,
            "status": self.status,
            "total": self.total,
            "processed": self.processed,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "current_subject": self.current_subject,
            "errors": self.errors[:20],
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "verdict_counts": self.verdict_counts,
        }


_lock = threading.Lock()
_scan_jobs: dict[str, ScanJobState] = {}
_active_session: dict[str, Any] | None = None
_oauth_states: dict[str, dict[str, Any]] = {}

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v2/userinfo"
GMAIL_MESSAGES_URL = "https://gmail.googleapis.com/gmail/v1/users/me/messages"
GOOGLE_SCOPES = "openid email https://www.googleapis.com/auth/gmail.readonly"


def resolve_imap_preset(email_addr: str) -> dict[str, Any]:
    """Infer IMAP host, port, and provider label from an email address."""
    addr = (email_addr or "").strip().lower()
    if "@" not in addr:
        return {"imap_host": "", "imap_port": 993, "provider": "Custom IMAP"}
    domain = addr.split("@", 1)[1]
    if domain in IMAP_PRESETS:
        host, port, label = IMAP_PRESETS[domain]
        return {"imap_host": host, "imap_port": port, "provider": label}
    return {"imap_host": f"imap.{domain}", "imap_port": 993, "provider": f"IMAP ({domain})"}


def _connect_and_select(
    email_addr: str,
    password: str,
    imap_host: str,
    imap_port: int,
    folder: str,
) -> tuple[imaplib.IMAP4, list[bytes], bool]:
    """Connect to IMAP, authenticate, select folder read-only, and list message IDs."""
    try:
        if imap_port == 143:
            conn: imaplib.IMAP4 = imaplib.IMAP4(imap_host, imap_port, timeout=15)
            conn.starttls()
        else:
            conn = imaplib.IMAP4_SSL(imap_host, imap_port, timeout=15)
    except Exception as exc:
        raise MailboxConnectionError(f"Could not connect to {imap_host}:{imap_port}: {exc}") from exc

    try:
        conn.login(email_addr, password)
    except imaplib.IMAP4.error as exc:
        try:
            conn.logout()
        except Exception:
            pass
        domain = email_addr.split("@", 1)[1].lower() if "@" in email_addr else ""
        hint = ""
        if domain in {"gmail.com", "googlemail.com"}:
            hint = " For Gmail with 2FA, use a 16-character Google App Password."
        elif domain in {"yahoo.com", "yahoo.co.in", "icloud.com", "me.com"}:
            hint = " For this provider, generate and use an App Password."
        raise MailboxAuthError(f"IMAP login failed: {exc}.{hint}") from exc

    try:
        status, _ = conn.select(folder, readonly=True)
        if status != "OK":
            raise MailboxError(f"Could not open folder '{folder}'")

        use_uid = True
        status, data = conn.uid("search", None, "ALL")
        if status != "OK":
            use_uid = False
            status, data = conn.search(None, "ALL")
        if status != "OK":
            raise MailboxError(f"Failed to search messages in '{folder}'")

        raw_ids = data[0].split() if data and data[0] else []
        return conn, raw_ids, use_uid
    except Exception:
        try:
            conn.logout()
        except Exception:
            pass
        raise


def clear_mailbox_data() -> None:
    """Clear existing emails/IOCs/campaigns and evidence files without breaking audit_log chain."""
    with SessionLocal() as session:
        session.query(EmailIOC).delete()
        session.query(Hop).delete()
        session.query(AuthResult).delete()
        session.query(Email).delete()
        session.query(Campaign).delete()
        session.query(IOC).delete()
        session.commit()

    evidence_dir = Path(config.DATA_DIR) / "evidence"
    if evidence_dir.exists():
        for eml_file in evidence_dir.glob("*.eml"):
            try:
                eml_file.chmod(0o644)
                eml_file.unlink()
            except Exception as exc:
                logger.warning("Could not remove old evidence %s: %s", eml_file.name, exc)

    write_audit_entry(action="mailbox_sync_reset", email_id="batch", actor="mailbox_sync")


def _extract_subject_preview(raw_bytes: bytes) -> str:
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes[:8192])
        return str(msg.get("Subject") or "(No Subject)")[:120]
    except Exception:
        return "(Email)"


def _clear_dns_caches() -> None:
    for fn in (
        auth_mod.dns_txt_cached,
        auth_mod.dns_spf_cached,
        domain_mod.dns_txt_cached,
        domain_mod.dns_a_cached,
        domain_mod.dns_mx_cached,
        domain_mod.dns_ns_cached,
        domain_mod.whois_lookup,
        ipintel_mod.geoip_lookup_online,
        ipintel_mod.reverse_dns,
    ):
        if hasattr(fn, "cache_clear"):
            fn.cache_clear()


def _fetch_message_bytes(
    conn: imaplib.IMAP4,
    msg_id: bytes,
    use_uid: bool,
) -> bytes | None:
    if use_uid:
        status, msg_data = conn.uid("fetch", msg_id, "(RFC822)")
    else:
        status, msg_data = conn.fetch(msg_id, "(RFC822)")
    if status != "OK" or not msg_data:
        return None
    for item in msg_data:
        if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], (bytes, bytearray)):
            return bytes(item[1])
    return None


def _run_scan_worker(
    job: ScanJobState,
    conn: imaplib.IMAP4,
    target_ids: list[bytes],
    use_uid: bool,
    live_checks: bool,
) -> None:
    settings = config.get_settings()
    prev_offline = settings.offline_mode
    if live_checks and prev_offline:
        settings.offline_mode = False
        _clear_dns_caches()

    raw_messages: list[bytes] = []
    try:
        for msg_id in target_ids:
            try:
                raw_bytes = _fetch_message_bytes(conn, msg_id, use_uid)
                if raw_bytes:
                    raw_messages.append(raw_bytes)
                else:
                    job.failed += 1
                    job.errors.append(f"Empty payload for message {msg_id.decode(errors='ignore')}")
            except Exception as exc:
                job.failed += 1
                job.errors.append(f"IMAP fetch error: {exc}")
    finally:
        try:
            conn.logout()
        except Exception:
            pass

    try:
        for raw_bytes in raw_messages:
            job.current_subject = _extract_subject_preview(raw_bytes)
            try:
                res = run_pipeline(raw_bytes)
                verdict = res.verdict_result.verdict if res.verdict_result else "unknown"
                base_verdict = verdict.split(" (")[0]
                job.verdict_counts[base_verdict] = job.verdict_counts.get(base_verdict, 0) + 1
                job.succeeded += 1
            except Exception as exc:
                job.failed += 1
                job.errors.append(f"Pipeline error for '{job.current_subject}': {exc}")
            finally:
                job.processed += 1

        job.status = "completed"
        job.current_subject = ""
        job.finished_at = datetime.now(timezone.utc).isoformat()
        with _lock:
            if _active_session and _active_session.get("email") == job.email:
                _active_session["last_sync_at"] = job.finished_at
                _active_session["scanned_count"] = job.succeeded
    except Exception as exc:
        job.status = "failed"
        job.errors.append(str(exc))
        job.finished_at = datetime.now(timezone.utc).isoformat()
    finally:
        if live_checks and prev_offline:
            settings.offline_mode = prev_offline
            _clear_dns_caches()


def start_mailbox_login_scan(
    email_addr: str,
    password: str,
    imap_host: str | None = None,
    imap_port: int | None = None,
    folder: str = "INBOX",
    limit: int = 50,
    replace_existing: bool = True,
    live_checks: bool = True,
) -> ScanJobState:
    """Authenticate via IMAP, optionally reset DB, and launch async scan of top *limit* emails."""
    clean_email = email_addr.strip()
    if not clean_email or "@" not in clean_email:
        raise MailboxError("Please enter a valid email address.")
    if not password:
        raise MailboxError("Password or app password is required.")

    preset = resolve_imap_preset(clean_email)
    host = (imap_host or "").strip() or preset["imap_host"]
    port = imap_port or preset["imap_port"]
    safe_limit = max(1, min(100, int(limit)))

    # Gmail App Passwords are often copied as "xxxx xxxx xxxx xxxx" with spaces
    is_gmail = clean_email.lower().endswith(("@gmail.com", "@googlemail.com"))
    clean_password = (
        password.replace(" ", "")
        if is_gmail and len(password.replace(" ", "")) == 16
        else password
    )

    conn, all_ids, use_uid = _connect_and_select(clean_email, clean_password, host, port, folder)

    # Newest received emails are at the tail of IMAP sequence/UID order.
    target_ids = list(reversed(all_ids[-safe_limit:]))

    if replace_existing:
        clear_mailbox_data()

    write_audit_entry(action="mailbox_login", email_id=clean_email, actor="mailbox_sync")

    job_id = uuid.uuid4().hex[:12]
    job = ScanJobState(
        job_id=job_id,
        email=clean_email,
        imap_host=host,
        folder=folder,
        total=len(target_ids),
    )

    with _lock:
        global _active_session
        _scan_jobs[job_id] = job
        _active_session = {
            "connected": True,
            "email": clean_email,
            "imap_host": host,
            "imap_port": port,
            "folder": folder,
            "connected_at": datetime.now(timezone.utc).isoformat(),
            "last_sync_at": None,
            "scanned_count": 0,
            "active_job_id": job_id,
        }

    worker = threading.Thread(
        target=_run_scan_worker,
        args=(job, conn, target_ids, use_uid, live_checks),
        daemon=True,
    )
    worker.start()

    return job


def get_scan_job(job_id: str) -> dict[str, Any] | None:
    with _lock:
        job = _scan_jobs.get(job_id)
        return job.to_dict() if job else None


def get_mailbox_session() -> dict[str, Any]:
    with _lock:
        if not _active_session:
            return {"connected": False}
        session_copy = dict(_active_session)
        job_id = session_copy.get("active_job_id")
        if job_id and job_id in _scan_jobs:
            session_copy["job"] = _scan_jobs[job_id].to_dict()
        return session_copy


def logout_mailbox() -> dict[str, Any]:
    with _lock:
        global _active_session
        prev_email = _active_session.get("email") if _active_session else None
        _active_session = None
    if prev_email:
        write_audit_entry(action="mailbox_logout", email_id=prev_email, actor="mailbox_sync")
    return {"connected": False}


def is_google_oauth_configured() -> bool:
    settings = config.get_settings()
    return bool(settings.google_client_id and settings.google_client_secret)


def create_google_auth_url(
    replace_existing: bool = True,
    live_checks: bool = True,
    limit: int = 50,
) -> str:
    """Build Google OAuth2 consent URL and register one-time state."""
    settings = config.get_settings()
    if not is_google_oauth_configured():
        raise MailboxError(
            "Google OAuth is not configured. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in .env."
        )

    state = secrets.token_urlsafe(24)
    with _lock:
        _oauth_states[state] = {
            "replace_existing": replace_existing,
            "live_checks": live_checks,
            "limit": max(1, min(100, int(limit))),
            "created_at": datetime.now(timezone.utc).timestamp(),
        }

    params = {
        "client_id": settings.google_client_id,
        "redirect_uri": settings.google_redirect_uri,
        "response_type": "code",
        "scope": GOOGLE_SCOPES,
        "access_type": "online",
        "prompt": "select_account",
        "state": state,
    }
    return f"{GOOGLE_AUTH_URL}?{urlencode(params)}"


def _run_gmail_scan_worker(
    job: ScanJobState,
    access_token: str,
    message_ids: list[str],
    live_checks: bool,
) -> None:
    settings = config.get_settings()
    prev_offline = settings.offline_mode
    if live_checks and prev_offline:
        settings.offline_mode = False
        _clear_dns_caches()

    headers = {"Authorization": f"Bearer {access_token}"}
    try:
        for msg_id in message_ids:
            try:
                resp = requests.get(
                    f"{GMAIL_MESSAGES_URL}/{msg_id}",
                    headers=headers,
                    params={"format": "raw"},
                    timeout=15,
                )
                resp.raise_for_status()
                raw_b64 = resp.json().get("raw", "")
                if not raw_b64:
                    job.failed += 1
                    job.errors.append(f"Empty raw payload for Gmail message {msg_id}")
                    continue
                # Pad base64url if needed
                padded = raw_b64 + "=" * (-len(raw_b64) % 4)
                raw_bytes = base64.urlsafe_b64decode(padded)
                job.current_subject = _extract_subject_preview(raw_bytes)
                res = run_pipeline(raw_bytes)
                verdict = res.verdict_result.verdict if res.verdict_result else "unknown"
                base_verdict = verdict.split(" (")[0]
                job.verdict_counts[base_verdict] = job.verdict_counts.get(base_verdict, 0) + 1
                job.succeeded += 1
            except Exception as exc:
                job.failed += 1
                job.errors.append(f"Gmail scan error ({msg_id}): {exc}")
            finally:
                job.processed += 1

        job.status = "completed"
        job.current_subject = ""
        job.finished_at = datetime.now(timezone.utc).isoformat()
        with _lock:
            if _active_session and _active_session.get("email") == job.email:
                _active_session["last_sync_at"] = job.finished_at
                _active_session["scanned_count"] = job.succeeded
    except Exception as exc:
        job.status = "failed"
        job.errors.append(str(exc))
        job.finished_at = datetime.now(timezone.utc).isoformat()
    finally:
        if live_checks and prev_offline:
            settings.offline_mode = prev_offline
            _clear_dns_caches()


def handle_google_oauth_callback(code: str, state: str) -> ScanJobState:
    """Exchange OAuth code, list top received Gmail messages, and launch scan worker."""
    with _lock:
        state_data = _oauth_states.pop(state, None)
    if not state_data:
        raise MailboxError("Invalid or expired Google OAuth state. Please try signing in again.")

    settings = config.get_settings()
    if not is_google_oauth_configured():
        raise MailboxError("Google OAuth is not configured on the backend.")

    token_resp = requests.post(
        GOOGLE_TOKEN_URL,
        data={
            "code": code,
            "client_id": settings.google_client_id,
            "client_secret": settings.google_client_secret,
            "redirect_uri": settings.google_redirect_uri,
            "grant_type": "authorization_code",
        },
        timeout=15,
    )
    if token_resp.status_code != 200:
        raise MailboxAuthError(f"Google token exchange failed: {token_resp.text}")

    access_token = token_resp.json().get("access_token", "")
    if not access_token:
        raise MailboxAuthError("Google OAuth did not return an access token.")

    auth_headers = {"Authorization": f"Bearer {access_token}"}
    user_resp = requests.get(GOOGLE_USERINFO_URL, headers=auth_headers, timeout=15)
    user_email = user_resp.json().get("email", "gmail-user") if user_resp.ok else "gmail-user"

    limit = state_data["limit"]
    list_resp = requests.get(
        GMAIL_MESSAGES_URL,
        headers=auth_headers,
        params={"maxResults": limit, "labelIds": "INBOX"},
        timeout=15,
    )
    if list_resp.status_code != 200:
        raise MailboxError(f"Failed to list Gmail inbox messages: {list_resp.text}")

    message_ids = [m["id"] for m in list_resp.json().get("messages", []) if m.get("id")]

    if state_data["replace_existing"]:
        clear_mailbox_data()

    write_audit_entry(action="mailbox_login_google", email_id=user_email, actor="google_oauth")

    job_id = uuid.uuid4().hex[:12]
    job = ScanJobState(
        job_id=job_id,
        email=user_email,
        imap_host="Gmail API (OAuth2)",
        folder="INBOX",
        total=len(message_ids),
    )

    with _lock:
        global _active_session
        _scan_jobs[job_id] = job
        _active_session = {
            "connected": True,
            "email": user_email,
            "imap_host": "Gmail API (OAuth2)",
            "folder": "INBOX",
            "connected_at": datetime.now(timezone.utc).isoformat(),
            "last_sync_at": None,
            "scanned_count": 0,
            "active_job_id": job_id,
        }

    worker = threading.Thread(
        target=_run_gmail_scan_worker,
        args=(job, access_token, message_ids, state_data["live_checks"]),
        daemon=True,
    )
    worker.start()

    return job
