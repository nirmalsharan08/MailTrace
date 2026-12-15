#!/usr/bin/env python3
"""Maintenance CLI for MailTrace.

Commands:
    python -m app.maintenance purge    # Purge expired emails per retention policy
"""
from __future__ import annotations

import sys
from typing import Any

from .forensics.custody import purge_expired_emails


def purge_expired() -> dict[str, Any]:
    """Purge emails older than RETENTION_DAYS."""
    return purge_expired_emails()


def main() -> int:
    """CLI entry point."""
    if len(sys.argv) < 2:
        print("Usage: python -m app.maintenance <command>")
        print("Commands: purge")
        return 1

    command = sys.argv[1]
    if command == "purge":
        result = purge_expired()
        if result.get("success"):
            print(f"Successfully purged {result['purged_count']} emails")
            return 0
        print(f"Purge failed: {result.get('errors') or result.get('error')}")
        return 1

    print(f"Unknown command: {command}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
