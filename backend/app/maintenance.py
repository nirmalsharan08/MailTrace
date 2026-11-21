#!/usr/bin/env python3
"""Maintenance CLI for MailTrace.

Commands:
    python -m app.maintenance purge    # Purge expired emails per retention policy

Also available as Makefile targets:
    make purge
"""
from __future__ import annotations

import pathlib
import sys
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import delete

from .config import get_settings
from .db import SessionLocal
from .forensics.custody import write_audit_entry
from .models import AuditLog, Email


def purge_expired() -> dict[str, Any]:
    """Purge emails older than RETENTION_DAYS.

    Returns:
        Dict with success status, purged_count, retention_days, and errors.
    """
    settings = get_settings()
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=settings.retention_days)

    purged_count = 0
    errors: list[str] = []

    print(f"Purging emails older than {cutoff.isoformat()} (retention: {settings.retention_days} days)...")

    try:
        with SessionLocal() as db:
            # Get expired emails
            expired_emails = db.query(Email).filter(
                Email.received_at < cutoff
            ).all()

            if not expired_emails:
                print("Nothing to purge.")
                return {
                    "success": True,
                    "purged_count": 0,
                    "retention_days": settings.retention_days,
                    "errors": [],
                    "message": "No emails to purge"
                }

            deleted_ids = [e.id for e in expired_emails]

            # Delete related records first (foreign key constraints)
            # Delete email_iocs, auth_results, hops, etc.
            from sqlalchemy import text
            db.execute(text("DELETE FROM email_iocs WHERE email_id IN :ids"), {"ids": deleted_ids})
            db.execute(text("DELETE FROM auth_results WHERE email_id IN :ids"), {"ids": deleted_ids})
            db.execute(text("DELETE FROM hops WHERE email_id IN :ids"), {"ids": deleted_ids})
            db.execute(
                text("DELETE FROM iocs WHERE id IN (SELECT ioc_id FROM email_iocs)")
            )  # Clean up orphaned IOCs

            # Delete evidence files
            for email in expired_emails:
                try:
                    evidence_path = email.raw_path
                    if evidence_path and pathlib.Path(evidence_path).exists():
                        pathlib.Path(evidence_path).unlink()
                except Exception as e:
                    errors.append(f"Failed to delete evidence for {email.sha256[:8]}: {e}")

            # Delete emails
            db.execute(delete(Email).where(Email.id.in_(deleted_ids)))

            # Delete audit log entries for purged emails
            db.execute(
                delete(AuditLog).where(AuditLog.email_id.in_([str(i) for i in deleted_ids]))
            )

            db.commit()
            purged_count = len(deleted_ids)

            print(f"Purged {purged_count} emails.")

            # Log purge action to audit log
            write_audit_entry(
                action="purge",
                email_id="batch",
                actor="system",
                details={
                    "purged_count": purged_count,
                    "retention_days": settings.retention_days,
                    "cutoff": cutoff.isoformat(),
                    "errors": errors[:10] if errors else []
                }
            )

            return {
                "success": True,
                "purged_count": purged_count,
                "retention_days": settings.retention_days,
                "errors": errors,
            }

    except Exception as e:
        return {
            "success": False,
            "purged_count": purged_count,
            "retention_days": settings.retention_days,
            "errors": [str(e)],
        }


def main() -> int:
    """CLI entry point."""
    if len(sys.argv) < 2:
        print("Usage: python -m app.maintenance <command>")
        print("Commands: purge")
        return 1

    command = sys.argv[1]

    if command == "purge":
        result = purge_expired()
        if result["success"]:
            print(f"Successfully purged {result['purged_count']} emails")
            return 0
        else:
            print(f"Purge failed: {result['errors']}")
            return 1
    else:
        print(f"Unknown command: {command}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
