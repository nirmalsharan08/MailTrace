"""Forensics module for chain-of-custody and evidence handling."""
from .custody import (
    get_audit_entries,
    hash_email_content,
    mask_email_address,
    purge_expired_emails,
    store_evidence,
    verify_audit_chain,
    write_audit_entry,
)

__all__ = [
    "store_evidence",
    "write_audit_entry",
    "verify_audit_chain",
    "hash_email_content",
    "get_audit_entries",
    "mask_email_address",
    "purge_expired_emails",
]
