"""Forensics chain-of-custody module per CLAUDE.md section 8."""
from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select

from .. import config
from ..db import SessionLocal
from ..models import IOC, AuditLog, Email, EmailIOC
from ..utils.pii import mask_email_address

logger = logging.getLogger(__name__)


def _utc_now_naive() -> datetime:
    """Return current UTC time without tzinfo for consistent SQLite round-trips."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def store_evidence(raw_bytes: bytes, sha256: str) -> Path:
    """Store raw email evidence read-only under data/evidence/<sha256>.eml."""
    settings = config.get_settings()
    settings.ensure_dirs()

    evidence_dir = Path(config.DATA_DIR) / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    evidence_path = evidence_dir / f"{sha256}.eml"

    if not evidence_path.exists():
        evidence_path.write_bytes(raw_bytes)
        evidence_path.chmod(0o444)
        logger.info("Stored evidence at %s", evidence_path)
    else:
        logger.info("Evidence already exists at %s", evidence_path)

    return evidence_path


def write_audit_entry(
    action: str,
    email_id: str,
    actor: str = "system",
    details: dict[str, Any] | None = None,
    db_session=None,
) -> str:
    """Write a hash-chained audit log entry.

    Hash chain: entry_hash = SHA256(prev_hash || ts || actor || action || email_id)
    """
    del details  # Kept in signature for caller compatibility; hash input is fixed by spec.
    ts_dt = _utc_now_naive()
    ts_str = ts_dt.isoformat()

    def _insert(session) -> str:
        prev_entry = session.query(AuditLog).order_by(AuditLog.id.desc()).first()
        prev_hash = prev_entry.entry_hash if prev_entry else "0" * 64
        entry_hash = compute_entry_hash(prev_hash, ts_str, actor, action, email_id)
        entry = AuditLog(
            ts=ts_dt,
            actor=actor,
            action=action,
            email_id=email_id,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        session.add(entry)
        session.commit()
        logger.info("Audit entry written: %s for %s", action, email_id[:8])
        return entry_hash

    try:
        if db_session is not None:
            return _insert(db_session)
        with SessionLocal() as session:
            return _insert(session)
    except Exception as exc:
        logger.error("Failed to write audit entry: %s", exc)
        return ""


def _verify_entries(entries: list[AuditLog]) -> dict[str, Any]:
    if not entries:
        return {
            "valid": True,
            "message": "No audit entries found",
            "total_entries": 0,
        }

    prev_hash = "0" * 64
    for entry in entries:
        ts_dt = entry.ts
        if ts_dt.tzinfo is not None:
            ts_dt = ts_dt.replace(tzinfo=None)
        expected_hash = compute_entry_hash(
            prev_hash,
            ts_dt.isoformat(),
            entry.actor,
            entry.action,
            entry.email_id,
        )
        if entry.entry_hash != expected_hash:
            return {
                "valid": False,
                "message": f"Chain broken at entry {entry.id}",
                "entry_id": entry.id,
                "expected_hash": expected_hash,
                "actual_hash": entry.entry_hash,
                "ts": entry.ts,
                "action": entry.action,
                "total_entries": len(entries),
            }
        prev_hash = entry.entry_hash

    return {
        "valid": True,
        "message": "Audit chain verified successfully",
        "total_entries": len(entries),
    }


def verify_audit_chain(db_session=None) -> dict[str, Any]:
    """Verify the integrity of the hash-chained audit log."""
    try:
        if db_session is not None:
            entries = db_session.query(AuditLog).order_by(AuditLog.id).all()
            return _verify_entries(entries)
        with SessionLocal() as session:
            entries = session.query(AuditLog).order_by(AuditLog.id).all()
            return _verify_entries(entries)
    except Exception as exc:
        return {
            "valid": False,
            "message": f"Database error: {exc}",
            "total_entries": 0,
        }


def hash_email_content(raw_bytes: bytes) -> str:
    """Compute SHA-256 hash of email content."""
    return hashlib.sha256(raw_bytes).hexdigest()


def compute_entry_hash(prev_hash: str, ts: str, actor: str, action: str, email_id: str) -> str:
    """Compute SHA-256 hash for an audit log entry."""
    hash_input = f"{prev_hash}{ts}{actor}{action}{email_id}"
    return hashlib.sha256(hash_input.encode()).hexdigest()


def get_audit_entries(skip: int = 0, limit: int = 100, db_session=None) -> list[dict[str, Any]]:
    """Get audit log entries as dictionaries."""
    def _fetch(session) -> list[dict[str, Any]]:
        query = session.query(AuditLog).order_by(AuditLog.id.desc()).offset(skip).limit(limit)
        return [
            {
                "id": entry.id,
                "ts": entry.ts.isoformat() if hasattr(entry.ts, "isoformat") else entry.ts,
                "actor": entry.actor,
                "action": entry.action,
                "email_id": entry.email_id,
                "prev_hash": entry.prev_hash,
                "entry_hash": entry.entry_hash,
            }
            for entry in query
        ]

    try:
        if db_session is not None:
            return _fetch(db_session)
        with SessionLocal() as session:
            return _fetch(session)
    except Exception as exc:
        logger.error("Failed to get audit entries: %s", exc)
        return []


def purge_expired_emails(db_session=None) -> dict[str, Any]:
    """Purge emails older than RETENTION_DAYS and preserve audit chain integrity."""
    settings = config.get_settings()
    cutoff = _utc_now_naive() - timedelta(days=settings.retention_days)
    purged_count = 0
    errors: list[str] = []

    def _run(session) -> dict[str, Any]:
        nonlocal purged_count
        expired_emails = session.query(Email).filter(Email.received_at < cutoff).all()
        if not expired_emails:
            return {
                "success": True,
                "purged_count": 0,
                "retention_days": settings.retention_days,
                "errors": [],
                "message": "No emails to purge",
            }

        for email in expired_emails:
            try:
                if email.raw_path:
                    evidence_path = Path(email.raw_path)
                    if evidence_path.exists():
                        evidence_path.chmod(0o644)
                        evidence_path.unlink()
                session.delete(email)
                purged_count += 1
            except Exception as exc:
                errors.append(f"Failed to purge {email.sha256[:8]}: {exc}")

        session.flush()
        # Clean up orphaned IOC rows without touching audit_log (preserves hash chain).
        referenced_iocs = select(EmailIOC.ioc_id)
        session.query(IOC).filter(~IOC.id.in_(referenced_iocs)).delete(synchronize_session=False)
        session.commit()

        write_audit_entry(
            action="purge",
            email_id="batch",
            actor="system",
            details={"purged_count": purged_count, "retention_days": settings.retention_days},
            db_session=session,
        )
        return {
            "success": True,
            "purged_count": purged_count,
            "retention_days": settings.retention_days,
            "errors": errors,
        }

    try:
        if db_session is not None:
            return _run(db_session)
        with SessionLocal() as session:
            return _run(session)
    except Exception as exc:
        return {"success": False, "error": str(exc), "purged_count": purged_count, "errors": [str(exc)]}


__all__ = [
    "store_evidence",
    "write_audit_entry",
    "verify_audit_chain",
    "hash_email_content",
    "compute_entry_hash",
    "get_audit_entries",
    "mask_email_address",
    "purge_expired_emails",
]
