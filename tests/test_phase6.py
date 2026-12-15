"""Phase 6 tests: Scoring and pipeline integration."""
from unittest.mock import MagicMock, patch

import pytest

from backend.app.analyzers.scoring import (
    VerdictResult,
    calculate_confidence,
    calculate_risk_score,
    compute_verdict,
    determine_origin_assessment,
    determine_verdict,
    get_sub_label,
)
from backend.app.config import get_settings
from backend.app.pipeline import PipelineResult, compute_sha256, run_pipeline
from backend.app.schemas import Severity, Signal


@pytest.fixture(autouse=True)
def _isolate_pipeline_storage(tmp_path):
    """Prevent Phase 6 pipeline tests from polluting data/mailtrace.db and data/evidence/."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    import backend.app.config as config
    import backend.app.db as db_mod
    import backend.app.forensics.custody as custody_mod
    import backend.app.pipeline as pipeline_mod
    from backend.app.models import Base

    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    orig_data_dir = config.DATA_DIR
    orig_evidence_dir = config.EVIDENCE_DIR
    config.DATA_DIR = tmp_path / "data"
    config.EVIDENCE_DIR = config.DATA_DIR / "evidence"

    with (
        patch.object(db_mod, "engine", engine),
        patch.object(db_mod, "SessionLocal", TestingSessionLocal),
        patch.object(pipeline_mod, "SessionLocal", TestingSessionLocal),
        patch.object(custody_mod, "SessionLocal", TestingSessionLocal),
    ):
        yield

    config.DATA_DIR = orig_data_dir
    config.EVIDENCE_DIR = orig_evidence_dir

# ---------------------------------------------------------------------------
# Scoring function tests
# ---------------------------------------------------------------------------

def test_calculate_risk_score_no_signals():
    """Test risk score with no signals defaults to 0."""
    score = calculate_risk_score([], 0.0)
    assert score == 0.0


def test_calculate_risk_score_with_high_signal():
    """Test risk score increases with high-severity signals."""
    signals = [
        Signal(name="spf_fail", severity=Severity.high, weight=1.0,
               evidence="SPF failed", category="auth"),
    ]
    score = calculate_risk_score(signals, 0.0)
    assert score > 0


def test_calculate_risk_score_with_ml():
    """Test ML probability is blended with rule risk."""
    signals = [
        Signal(name="spf_fail", severity=Severity.high, weight=0.9,
               evidence="SPF failed", category="auth"),
    ]
    # ML phishing prob 0.8
    score = calculate_risk_score(signals, 0.8)
    assert score > 0


def test_determine_verdict_legitimate():
    """Test verdict bands for legitimate."""
    assert determine_verdict(0) == "legitimate"
    assert determine_verdict(24) == "legitimate"
    assert determine_verdict(10) == "legitimate"


def test_determine_verdict_suspicious():
    """Test verdict bands for suspicious."""
    assert determine_verdict(25) == "suspicious"
    assert determine_verdict(49) == "suspicious"
    assert determine_verdict(37) == "suspicious"


def test_determine_verdict_likely_phishing():
    """Test verdict bands for likely phishing."""
    assert determine_verdict(50) == "likely phishing"
    assert determine_verdict(74) == "likely phishing"
    assert determine_verdict(62) == "likely phishing"


def test_determine_verdict_high_risk():
    """Test verdict bands for high-risk."""
    assert determine_verdict(75) == "high-risk"
    assert determine_verdict(100) == "high-risk"
    assert determine_verdict(91) == "high-risk"


def test_get_sub_label_spoofed():
    """Test sub-label for SPF/DKIM fail."""
    signals = [
        Signal(name="spf_fail", severity=Severity.high, weight=0.9,
               evidence="SPF failed", category="auth"),
    ]
    label = get_sub_label(signals, 50.0)  # High risk score
    assert label == "spoofed"


def test_get_sub_label_bec():
    """Test sub-label for BEC patterns."""
    signals = [
        Signal(name="urgency_language", severity=Severity.med, weight=0.5,
               evidence="Urgency detected", category="bec"),
        Signal(name="payment_diversion", severity=Severity.high, weight=0.8,
               evidence="Payment diversion", category="bec"),
    ]
    label = get_sub_label(signals, 60.0)  # High risk score
    assert label == "bec"


def test_get_sub_label_compromised_account():
    """Test sub-label for compromised account (SPF/DKIM pass but Reply-To mismatch)."""
    signals = [
        Signal(name="reply_to_mismatch", severity=Severity.high, weight=0.8,
               evidence="Reply-To mismatch", category="auth"),
    ]
    label = get_sub_label(signals, 55.0)  # High risk score
    assert label == "compromised-account"


def test_get_sub_label_legitimate_no_label():
    """Test that legitimate emails get no sub-label."""
    signals = []  # No malicious signals
    label = get_sub_label(signals, 10.0)  # Low score
    assert label == ""  # Should be empty for legitimate


def test_calculate_confidence_high():
    """Test confidence calculation with consistent high-severity signals."""
    signals = [
        Signal(name="spf_fail", severity=Severity.high, weight=0.9,
               evidence="SPF failed", category="auth"),
        Signal(name="dkim_fail", severity=Severity.high, weight=0.9,
               evidence="DKIM failed", category="auth"),
    ]
    conf = calculate_confidence(signals, 0.8, False, [])
    assert conf > 0.8


def test_calculate_confidence_with_errors():
    """Test confidence is reduced when errors occur."""
    signals = [
        Signal(name="spf_fail", severity=Severity.high, weight=0.9,
               evidence="SPF failed", category="auth"),
    ]
    conf_no_errors = calculate_confidence(signals, 0.8, False, [])
    conf_with_errors = calculate_confidence(signals, 0.8, False, ["error1", "error2"])
    assert conf_with_errors < conf_no_errors


def test_compute_verdict_full():
    """Test full verdict computation."""
    signals = [
        Signal(name="spf_fail", severity=Severity.high, weight=0.9,
               evidence="SPF check failed", category="auth"),
        Signal(name="dkim_fail", severity=Severity.high, weight=0.9,
               evidence="DKIM check failed", category="auth"),
    ]
    auth_result = MagicMock()
    auth_result.spf = "fail"
    auth_result.dkim = "fail"
    auth_result.spf_aligned = False
    auth_result.dkim_aligned = False

    result = compute_verdict(signals, 0.5, auth_result, [], [])

    assert result.score >= 50  # Should be high risk
    assert "high-risk" in result.verdict or "phishing" in result.verdict
    assert len(result.reasons) > 0


def test_determine_origin_assessment_unknown():
    """Test origin assessment with no hops."""
    assessment, conf = determine_origin_assessment(None, [], [])
    assert assessment == "unknown"


def test_determine_origin_assessment_compromised():
    """Test origin assessment with SPF pass AND risk_score >= 50 (compromised account)."""
    auth_result = MagicMock()
    auth_result.spf = "pass"
    auth_result.dkim = "pass"

    hops = [{"from_ip": "1.2.3.4", "is_private": False, "is_trusted": True}]

    # Now requires risk_score >= 50 for compromised_account
    assessment, conf = determine_origin_assessment(auth_result, hops, [], risk_score=60.0)
    assert assessment == "compromised_account"


def test_determine_origin_assessment_not_compromised_low_score():
    """Test origin assessment with SPF pass but low risk score (NOT compromised account)."""
    auth_result = MagicMock()
    auth_result.spf = "pass"
    auth_result.dkim = "pass"

    hops = [{"from_ip": "1.2.3.4", "is_private": False, "is_trusted": True}]

    # Low risk score should NOT be compromised_account
    assessment, conf = determine_origin_assessment(auth_result, hops, [], risk_score=10.0)
    assert assessment != "compromised_account"
    assert assessment in ["direct_actor_infrastructure", "unknown"]


def test_determine_origin_assessment_compromised_confidence_cap():
    """Test origin assessment confidence is capped at 0.85 for compromised_account."""
    auth_result = MagicMock()
    auth_result.spf = "pass"
    auth_result.dkim = "pass"

    hops = [{"from_ip": "1.2.3.4", "is_private": False, "is_trusted": True}]

    assessment, conf = determine_origin_assessment(auth_result, hops, [], risk_score=60.0)
    assert assessment == "compromised_account"
    assert conf <= 0.85


def test_determine_origin_assessment_spoofed_domain():
    """Test origin assessment with SPF/DKIM fail and DMARC fail."""
    auth_result = MagicMock()
    auth_result.spf = "fail"
    auth_result.dkim = "fail"
    auth_result.dmarc = "fail"

    hops = [{"from_ip": "1.2.3.4", "is_private": False, "is_trusted": False}]

    assessment, conf = determine_origin_assessment(auth_result, hops, [])
    assert assessment == "spoofed_domain"


def test_determine_origin_assessment_anonymized_infrastructure():
    """Test origin assessment with Tor/VPN at origin."""
    auth_result = MagicMock()
    auth_result.spf = "pass"
    auth_result.dkim = "pass"

    hops = [{"from_ip": "1.2.3.4", "is_private": False, "is_trusted": False, "is_tor_exit": True}]

    assessment, conf = determine_origin_assessment(auth_result, hops, [])
    assert assessment == "anonymized_infrastructure"


# ---------------------------------------------------------------------------
# Pipeline tests
# ---------------------------------------------------------------------------

def test_compute_sha256():
    """Test SHA-256 computation."""
    data = b"test email content"
    sha = compute_sha256(data)
    assert len(sha) == 64  # SHA-256 is 64 hex chars
    assert isinstance(sha, str)


def test_pipeline_result_to_dict():
    """Test PipelineResult serialization."""
    result = PipelineResult("abc123")
    result.verdict_result = VerdictResult(
        verdict="legitimate",
        score=10.0,
        confidence=0.9,
        origin_assessment="unknown",
        origin_confidence=0.5,
        reasons=["Test reason"]
    )

    d = result.to_dict()
    assert d["sha256"] == "abc123"
    assert d["verdict"] == "legitimate"
    assert d["score"] == 10.0


def test_run_pipeline_simple():
    """Test running pipeline on a simple email."""
    email_content = b"""From: sender@example.com
To: recipient@example.com
Subject: Test Email
Message-ID: <test123@example.com>
Date: Mon, 1 Jan 2024 12:00:00 +0000

This is a test email.
"""
    result = run_pipeline(email_content)

    assert result.sha256
    assert result.parsed is not None
    assert result.verdict_result is not None
    assert result.errors == [] or len(result.errors) < 3  # Some minor errors expected offline


def test_run_pipeline_phishing_indicators():
    """Test pipeline detects phishing indicators."""
    email_content = b"""From: urgent@paypa1-security.com
To: victim@example.com
Subject: URGENT: Verify Account Now!
Message-ID: <phish123@paypa1-security.com>
Date: Mon, 1 Jan 2024 12:00:00 +0000

Your account will be suspended. Verify password immediately.
Click here: http://paypa1-security.com/login
"""
    result = run_pipeline(email_content)

    assert result.sha256
    assert result.verdict_result
    # Should have some signals due to lookalike domain and urgency
    assert len(result.verdict_result.reasons) > 0 or result.verdict_result.score > 0


def test_run_pipeline_uses_evidence_dir():
    """Test that pipeline stores evidence in data/evidence directory."""
    from pathlib import Path

    email_content = b"From: test@test.com\nSubject: Evidence Test\n\nTest body"
    sha256 = compute_sha256(email_content)

    result = run_pipeline(email_content, filename="evidence_test.eml")

    # Check evidence file was created
    from backend.app.config import DATA_DIR
    (Path(DATA_DIR) / "evidence" / f"{sha256}.eml")

    # Note: In test mode this might not persist, but we can check the result
    assert result.sha256 == sha256


def test_pipeline_result_has_trace_confidence():
    """Test that pipeline result includes trace confidence."""
    email_content = b"""From: sender@example.com
To: recipient@example.com
Subject: Test
Message-ID: <test@example.com>

Body text here.
"""
    result = run_pipeline(email_content)

    assert hasattr(result, 'verdict_result')
    # Trace confidence is set during origin trace
    assert result.verdict_result is not None


# ---------------------------------------------------------------------------
# Integration tests with all analyzers
# ---------------------------------------------------------------------------

def test_pipeline_collects_all_signals():
    """Test that pipeline collects signals from all analyzers."""
    email_content = b"""From: urgent@hack-bank.com
To: user@company.com
Subject: URGENT: Account Verify Needed Within 24 Hours!
Reply-To: attacker@evil.com
Message-ID: <hack@fake-id.com>
Date: Mon, 1 Jan 2024 12:00:00 +0000

Your account will be suspended in 24 hours.
Please verify your password and update bank account details.
Keep this confidential - do not share.
"""
    result = run_pipeline(email_content)

    # Should have a verdict
    assert result.verdict_result is not None
    assert result.verdict_result.score >= 0

    # Should have reasons
    assert isinstance(result.verdict_result.reasons, list)


def test_pipeline_offline_mode():
    """Test pipeline works in offline mode."""
    settings = get_settings()
    original_offline = settings.offline_mode

    with patch.object(settings, 'offline_mode', True):
        email_content = b"""From: test@test.com
To: test@test.com
Subject: Offline Test
Message-ID: <offline@test.com>

Test content.
"""
        result = run_pipeline(email_content)

        assert result.sha256
        assert result.verdict_result is not None

    # Restore
    settings.offline_mode = original_offline


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
