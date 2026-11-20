"""Forensics chain-of-custody module per CLAUDE.md section 8."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config import get_settings, DATA_DIR
from ..db import SessionLocal
from ..models import Email, AuditLog

logger = __import__("logging").getLogger(__name__)


def store_evidence(raw_bytes: bytes, sha256: str) -> Path:
    """
    Store raw email evidence under data/evidence/<sha256>.eml.

    The file is stored read-only (chmod 444) and never modified.
    Returns the path to the evidence file.
    """
    settings = get_settings()
    settings.ensure_dirs()

    evidence_dir = DATA_DIR / "evidence"
    evidence_path = evidence_dir / f"{sha256}.eml"

    # Don't overwrite existing evidence files
    if not evidence_path.exists():
        evidence_path.write_bytes(raw_bytes)
        # Set read-only permissions (0o444)
        evidence_path.chmod(0o444)
        logger.info(f"Stored evidence at {evidence_path}")
    else:
        logger.info(f"Evidence already exists at {evidence_path}")

    return evidence_path


def write_audit_entry(
    action: str,
    email_id: str,
    actor: str = "system",
    details: dict[str, Any] | None = None,
) -> str:
    """
    Write a hash-chained audit log entry.

    Hash chain: entry_hash = SHA256(prev_hash || ts || actor || action || email_id)
    Each entry's hash includes the previous entry's hash, creating an immutable chain.

    Returns the entry hash.
    """
    prev_entry = None
    prev_hash = "0" * 64
    try:
        with SessionLocal() as session:
            prev_entry = session.query(AuditLog).order_by(AuditLog.id.desc()).first()
            prev_hash = prev_entry.entry_hash if prev_entry else "0" * 64
    except Exception:
        pass

    # Get current timestamp as datetime (timezone-naive for SQLite compatibility)
    ts_dt = datetime.utcnow()

    # Create entry first
    try:
        with SessionLocal() as session:
            entry = AuditLog(
                ts=ts_dt,
                actor=actor,
                action=action,
                email_id=email_id,
                prev_hash=prev_hash,
            )
            session.add(entry)
            session.commit()

            # Now compute hash using the actual stored timestamp (after SQLite roundtrip)
            # SQLite stores datetime without timezone, convert to ISO string format
            ts_str = ts_dt.isoformat()
            hash_input = f"{prev_hash}{ts_str}{actor}{action}{email_id}"

            entry_hash = hashlib.sha256(hash_input.encode()).hexdigest()

            # Update the entry with the computed hash
            entry.entry_hash = entry_hash
            session.commit()

            logger.info(f"Audit entry written: {action} for {email_id[:8]}...")
            return entry_hash
    except Exception as e:
        logger.error(f"Failed to write audit entry: {e}")
        return ""


def verify_audit_chain(db_session=None) -> dict[str, Any]:
    """
    Verify the integrity of the hash-chained audit log.

    Walks the chain and reports whether it has been tampered with.
    Returns dict with 'valid', 'message', and optional details.
    """
    entries: list[AuditLog] = []
    try:
        session = db_session if db_session else SessionLocal()
        entries = session.query(AuditLog).order_by(AuditLog.id).all()
    except Exception as e:
        return {
            "valid": False,
            "message": f"Database error: {e}",
            "total_entries": 0,
        }

    if not entries:
        return {
            "valid": True,
            "message": "No audit entries found",
            "total_entries": 0,
        }

    prev_hash = "0" * 64
    for entry in entries:
        # Reconstruct expected hash - use timezone-naive ISO format for consistency
        # SQLite stores datetime without timezone, so we strip it for hashing
        ts_dt = entry.ts
        if ts_dt.tzinfo is not None:
            ts_dt = ts_dt.replace(tzinfo=None)
        ts_str = ts_dt.isoformat()
        hash_input = f"{prev_hash}{ts_str}{entry.actor}{entry.action}{entry.email_id}"
        expected_hash = hashlib.sha256(hash_input.encode()).hexdigest()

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


def hash_email_content(raw_bytes: bytes) -> str:
    """Compute SHA-256 hash of email content."""
    return hashlib.sha256(raw_bytes).hexdigest()


def compute_entry_hash(prev_hash: str, ts: str, actor: str, action: str, email_id: str) -> str:
    """
    Compute the hash for an audit log entry.

    Used for verification and testing.
    """
    hash_input = f"{prev_hash}{ts}{actor}{action}{email_id}"
    return hashlib.sha256(hash_input.encode()).hexdigest()


def get_audit_entries(skip: int = 0, limit: int = 100) -> list[dict[str, Any]]:
    """Get audit log entries as dictionaries."""
    entries = []
    try:
        with SessionLocal() as session:
            query = session.query(AuditLog).order_by(AuditLog.id.desc()).offset(skip).limit(limit)
            for entry in query:
                entries.append({
                    "id": entry.id,
                    "ts": entry.ts,
                    "actor": entry.actor,
                    "action": entry.action,
                    "email_id": entry.email_id,
                    "prev_hash": entry.prev_hash,
                    "entry_hash": entry.entry_hash,
                })
    except Exception as e:
        logger.error(f"Failed to get audit entries: {e}")

    return entries


def mask_email_address(email: str) -> str:
    """
    Mask local part of email address if MASK_PII is enabled.

    Example: john.doe@example.com -> j***@example.com
    """
    settings = get_settings()
    if not settings.mask_pii:
        return email

    if "@" not in email:
        return email

    local, domain = email.rsplit("@", 1)
    if len(local) <= 1:
        return f"{local[0]}***@{domain}" if local else f"***@{domain}"

    return f"{local[0]}***@{domain}"


def purge_expired_emails() -> dict[str, Any]:
    """
    Purge emails older than RETENTION_DAYS.

    This is a CLI-friendly function that can be called via:
    python -m app.forgery.custody purge
    """
    settings = get_settings()
    cutoff = datetime.now(timezone.utc).timestamp() - (settings.retention_days * 24 * 60 * 60)

    purged_count = 0
    errors = []

    try:
        with SessionLocal() as session:
            from sqlalchemy import func

            expired_emails = session.query(Email).filter(
                Email.received_at < datetime.fromtimestamp(cutoff, tz=timezone.utc)
            ).all()

            for email in expired_emails:
                try:
                    # Delete evidence file
                    evidence_path = Path(email.raw_path)
                    if evidence_path.exists():
                        evidence_path.unlink()

                    # Delete related records
                    session.delete(email)
                    purged_count += 1
                except Exception as e:
                    errors.append(f"Failed to purge {email.sha256[:8]}: {e}")

            if expired_emails:
                session.commit()

            # Log purge action
            write_audit_entry(
                action="purge",
                email_id="batch",
                actor="system",
                details={"purged_count": purged_count, "retention_days": settings.retention_days}
            )
    except Exception as e:
        return {"success": False, "error": str(e), "purged_count": purged_count, "errors": errors}

    return {
        "success": True,
        "purged_count": purged_count,
        "retention_days": settings.retention_days,
        "errors": errors,
    }