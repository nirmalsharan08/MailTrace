"""Tests for IMAP mailbox login and top-50 email scanning."""
from __future__ import annotations

import imaplib
import time
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import backend.app.config as config
import backend.app.db as db_mod
import backend.app.forensics.custody as custody_mod
import backend.app.mailbox as mailbox_mod
import backend.app.pipeline as pipeline_mod
from backend.app.db import get_db
from backend.app.mailbox import resolve_imap_preset
from backend.app.main import app
from backend.app.models import Base, Email


@pytest.fixture
def isolated_client(tmp_path):
    """TestClient backed by an isolated in-memory SQLite DB and tmp evidence dir."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def get_test_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    orig_data_dir = config.DATA_DIR
    orig_evidence_dir = config.EVIDENCE_DIR
    config.DATA_DIR = tmp_path / "data"
    config.EVIDENCE_DIR = config.DATA_DIR / "evidence"
    app.dependency_overrides[get_db] = get_test_db

    with (
        patch.object(db_mod, "engine", engine),
        patch.object(db_mod, "SessionLocal", TestingSessionLocal),
        patch.object(pipeline_mod, "SessionLocal", TestingSessionLocal),
        patch.object(custody_mod, "SessionLocal", TestingSessionLocal),
        patch.object(mailbox_mod, "SessionLocal", TestingSessionLocal),
    ):
        with mailbox_mod._lock:
            mailbox_mod._scan_jobs.clear()
            mailbox_mod._active_session = None

        # Seed one demo email to verify replace_existing=True clears it
        with TestingSessionLocal() as s:
            s.add(
                Email(
                    sha256="0" * 64,
                    subject="Old Demo Email",
                    from_addr="demo@example.com",
                    verdict="legitimate",
                    risk_score=10.0,
                    confidence=0.9,
                )
            )
            s.commit()

        with TestClient(app) as client:
            yield client, TestingSessionLocal

    app.dependency_overrides.pop(get_db, None)
    config.DATA_DIR = orig_data_dir
    config.EVIDENCE_DIR = orig_evidence_dir


def test_resolve_imap_preset():
    gmail = resolve_imap_preset("user@gmail.com")
    assert gmail["imap_host"] == "imap.gmail.com"
    assert gmail["imap_port"] == 993

    outlook = resolve_imap_preset("corp@outlook.com")
    assert outlook["imap_host"] == "outlook.office365.com"

    custom = resolve_imap_preset("alice@acme-corp.io")
    assert custom["imap_host"] == "imap.acme-corp.io"
    assert custom["imap_port"] == 993


def test_preset_endpoint(isolated_client):
    client, _ = isolated_client
    resp = client.get("/api/mailbox/preset", params={"email": "test@yahoo.com"})
    assert resp.status_code == 200
    assert resp.json()["imap_host"] == "imap.mail.yahoo.com"


def test_login_scan_bad_credentials_returns_401(isolated_client):
    client, _ = isolated_client
    mock_conn = MagicMock()
    mock_conn.login.side_effect = imaplib.IMAP4.error(b"[AUTHENTICATIONFAILED] Invalid credentials")

    with patch("backend.app.mailbox.imaplib.IMAP4_SSL", return_value=mock_conn):
        resp = client.post(
            "/api/mailbox/login-scan",
            json={"email": "user@gmail.com", "password": "wrong-password"},
        )

    assert resp.status_code == 401
    assert "App Password" in resp.json()["detail"]


def test_login_scan_fetches_newest_messages_and_replaces_demo(isolated_client):
    client, session_factory = isolated_client

    raw_msg_1 = (
        b"From: newsletter@trusted.org\r\n"
        b"To: user@gmail.com\r\n"
        b"Subject: Weekly Engineering Digest\r\n"
        b"Message-ID: <1@trusted.org>\r\n\r\n"
        b"Hello team, here is this week's engineering digest."
    )
    raw_msg_2 = (
        b"From: \"PayPal Support\" <alert@paypa1-verify.com>\r\n"
        b"To: user@gmail.com\r\n"
        b"Subject: URGENT: Verify your password immediately\r\n"
        b"Message-ID: <2@evil.com>\r\n\r\n"
        b"Your account will be suspended within 24 hours. Click http://paypa1-verify.com/login"
    )
    payload_by_uid = {b"101": raw_msg_1, b"102": raw_msg_2, b"103": raw_msg_1}

    mock_conn = MagicMock()
    mock_conn.select.return_value = ("OK", [b"3"])
    mock_conn.uid.side_effect = lambda cmd, *args: (
        ("OK", [b"101 102 103"])
        if cmd == "search"
        else ("OK", [(b"1 (RFC822 {100})", payload_by_uid[args[0]])])
    )

    with patch("backend.app.mailbox.imaplib.IMAP4_SSL", return_value=mock_conn):
        resp = client.post(
            "/api/mailbox/login-scan",
            json={
                "email": "user@gmail.com",
                "password": "app-password-1234",
                "limit": 2,
                "replace_existing": True,
                "live_checks": False,
            },
        )

    assert resp.status_code == 200
    job = resp.json()
    assert job["total"] == 2
    job_id = job["job_id"]

    # Wait briefly for background worker to finish
    for _ in range(40):
        status_resp = client.get(f"/api/mailbox/scan/{job_id}").json()
        if status_resp["status"] != "running":
            break
        time.sleep(0.05)

    assert status_resp["status"] == "completed"
    assert status_resp["processed"] == 2
    assert status_resp["succeeded"] == 2

    # Old demo email should have been cleared; only the 2 newest messages (103, 102) scanned
    emails_resp = client.get("/api/emails").json()
    subjects = {e["subject"] for e in emails_resp}
    assert "Old Demo Email" not in subjects
    assert "URGENT: Verify your password immediately" in subjects

    # Session reports connected email without leaking password, and logout clears it
    sess = client.get("/api/mailbox/session").json()
    assert sess["connected"] is True
    assert sess["email"] == "user@gmail.com"
    assert "password" not in sess

    logged_out = client.post("/api/mailbox/logout").json()
    assert logged_out["connected"] is False
    with session_factory() as s:
        assert s.query(Email).count() == len(emails_resp)


def test_google_oauth_providers_and_callback(isolated_client):
    import base64
    from urllib.parse import parse_qs, urlparse

    client, _ = isolated_client

    settings = config.get_settings()
    orig_id = settings.google_client_id
    orig_secret = settings.google_client_secret

    # Unconfigured when empty
    settings.google_client_id = ""
    settings.google_client_secret = ""
    prov = client.get("/api/mailbox/providers").json()
    assert prov["imap"] is True
    assert prov["google_oauth"] is False

    settings.google_client_id = "test-client-id"
    settings.google_client_secret = "test-client-secret"

    try:
        assert client.get("/api/mailbox/providers").json()["google_oauth"] is True

        login_resp = client.get("/api/mailbox/google/login?limit=2&replace_existing=true&live_checks=false")
        assert login_resp.status_code == 200
        auth_url = login_resp.json()["auth_url"]
        state = parse_qs(urlparse(auth_url).query)["state"][0]

        raw_eml = (
            b"From: alerts@github.com\r\n"
            b"To: user@gmail.com\r\n"
            b"Subject: Google OAuth Scanned Email\r\n"
            b"Message-ID: <gh-1@github.com>\r\n\r\n"
            b"Your pull request was merged."
        )
        raw_b64 = base64.urlsafe_b64encode(raw_eml).decode().rstrip("=")

        def fake_post(url, **kwargs):
            resp = MagicMock()
            resp.status_code = 200
            resp.json.return_value = {"access_token": "fake-access-token"}
            return resp

        def fake_get(url, **kwargs):
            resp = MagicMock()
            resp.status_code = 200
            resp.ok = True
            if "userinfo" in url:
                resp.json.return_value = {"email": "oauth.user@gmail.com"}
            elif url.endswith("/messages"):
                resp.json.return_value = {"messages": [{"id": "msg-1"}]}
            else:
                resp.json.return_value = {"raw": raw_b64}
            return resp

        with (
            patch("backend.app.mailbox.requests.post", side_effect=fake_post),
            patch("backend.app.mailbox.requests.get", side_effect=fake_get),
        ):
            cb_resp = client.get(
                f"/api/mailbox/google/callback?code=auth-code&state={state}",
                follow_redirects=False,
            )

        assert cb_resp.status_code in (302, 307)
        location = cb_resp.headers["location"]
        assert "scan_job=" in location
        job_id = location.split("scan_job=")[1].split("&")[0]

        for _ in range(40):
            job_status = client.get(f"/api/mailbox/scan/{job_id}").json()
            if job_status["status"] != "running":
                break
            time.sleep(0.05)

        assert job_status["status"] == "completed"
        assert job_status["succeeded"] == 1
        emails = client.get("/api/emails").json()
        assert any(e["subject"] == "Google OAuth Scanned Email" for e in emails)
    finally:
        settings.google_client_id = orig_id
        settings.google_client_secret = orig_secret
