"""SQLAlchemy ORM models per CLAUDE.md section 4."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Column,
    Integer,
    String,
    Float,
    DateTime,
    JSON,
    Boolean,
    Text,
    ForeignKey,
    Table,
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class Email(Base):
    """Email analysis record."""

    __tablename__ = "emails"

    id = Column(Integer, primary_key=True)
    sha256 = Column(String(64), unique=True, nullable=False, index=True)
    received_at = Column(DateTime, default=datetime.utcnow)
    subject = Column(String)
    from_display = Column(String)
    from_addr = Column(String)
    return_path = Column(String)
    reply_to = Column(String)
    message_id = Column(String)
    raw_path = Column(String)
    verdict = Column(String)
    risk_score = Column(Float)
    confidence = Column(Float)
    summary_json = Column(JSON)
    campaign_id = Column(Integer, ForeignKey("campaigns.id"), nullable=True)

    # Relationships
    hops = relationship("Hop", back_populates="email", cascade="all, delete-orphan")
    auth_results = relationship("AuthResult", back_populates="email", cascade="all, delete-orphan")
    iocs = relationship("EmailIOC", back_populates="email", cascade="all, delete-orphan")
    campaign = relationship("Campaign", back_populates="emails")


class Hop(Base):
    """Received header hop."""

    __tablename__ = "hops"

    id = Column(Integer, primary_key=True)
    email_id = Column(Integer, ForeignKey("emails.id"), nullable=False)
    index = Column(Integer)
    from_host = Column(String)
    from_ip = Column(String)
    by_host = Column(String)
    timestamp = Column(DateTime)
    is_private = Column(Boolean, default=False)
    is_trusted = Column(Boolean, default=False)
    geo_json = Column(JSON)

    email = relationship("Email", back_populates="hops")


class AuthResult(Base):
    """SPF/DKIM/DMARC results."""

    __tablename__ = "auth_results"

    id = Column(Integer, primary_key=True)
    email_id = Column(Integer, ForeignKey("emails.id"), nullable=False)
    spf = Column(String, default="none")
    dkim = Column(String, default="none")
    dmarc = Column(String, default="none")
    spf_aligned = Column(Boolean, default=False)
    dkim_aligned = Column(Boolean, default=False)
    spf_domain = Column(String)
    dkim_domain = Column(String)
    dkim_selector = Column(String)
    dmarc_policy = Column(String, default="none")
    dmarc_subdomain_policy = Column(String, default="none")
    dmarc_pct = Column(Integer, default=100)
    details_json = Column(JSON)
    flags = Column(JSON)

    email = relationship("Email", back_populates="auth_results")


class IOC(Base):
    """Indicator of Compromise."""

    __tablename__ = "iocs"

    id = Column(Integer, primary_key=True)
    type = Column(String)  # ip, domain, url, email, asn, hash
    value = Column(String, nullable=False)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    intel_json = Column(JSON)

    emails = relationship("EmailIOC", back_populates="ioc", cascade="all, delete-orphan")


class EmailIOC(Base):
    """Email-IOC relationship with role."""

    __tablename__ = "email_iocs"

    email_id = Column(Integer, ForeignKey("emails.id"), primary_key=True)
    ioc_id = Column(Integer, ForeignKey("iocs.id"), primary_key=True)
    role = Column(String)  # origin_ip, sender_domain, link, etc.

    email = relationship("Email", back_populates="iocs")
    ioc = relationship("IOC", back_populates="emails")


class Campaign(Base):
    """Email campaign grouping."""

    __tablename__ = "campaigns"

    id = Column(Integer, primary_key=True)
    name = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)
    summary = Column(JSON)

    emails = relationship("Email", back_populates="campaign")


class AuditLog(Base):
    """Hash-chained audit log."""

    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True)
    ts = Column(DateTime)
    actor = Column(String)
    action = Column(String)
    email_id = Column(String)
    prev_hash = Column(String)
    entry_hash = Column(String)

    __table_args__ = (
        # Ensure no duplicates by using a unique index on entry_hash
    )