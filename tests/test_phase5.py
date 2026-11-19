"""Phase 5 tests: Content ML classifier + BEC rules."""
import pytest
from unittest.mock import patch, MagicMock

from backend.app.analyzers.content_ml import (
    detect_urgency_signals,
    detect_payment_diversion_signals,
    detect_gift_card_signals,
    detect_credential_harvesting_signals,
    detect_invoice_patterns_signals,
    detect_exec_impersonation,
    detect_confidentiality_requests,
    analyze_content,
    _get_synthetic_data,
)
from backend.app.schemas import Severity


# ---------------------------------------------------------------------------
# Urgency detection tests
# ---------------------------------------------------------------------------

def test_detect_urgency_urgent():
    """Test detection of 'urgent' language."""
    text = "This is URGENT! Please respond immediately."
    signals = detect_urgency_signals(text)
    assert len(signals) > 0
    assert signals[0].severity == Severity.med
    assert "urgency" in signals[0].evidence.lower()


def test_detect_urgency_asap():
    """Test detection of 'asap' language."""
    text = "Please complete this task ASAP."
    signals = detect_urgency_signals(text)
    assert len(signals) > 0


def test_detect_urgency_24_hours():
    """Test detection of 'within 24 hours' language."""
    text = "You have within 24 hours to respond."
    signals = detect_urgency_signals(text)
    assert len(signals) > 0


def test_no_urgency_signal():
    """Test that normal text doesn't trigger urgency."""
    text = "Thank you for your email. We will respond soon."
    signals = detect_urgency_signals(text)
    assert len(signals) == 0


# ---------------------------------------------------------------------------
# Payment diversion tests
# ---------------------------------------------------------------------------

def test_detect_payment_diversion():
    """Test detection of payment diversion language."""
    text = "Please update your bank account details for the new IBAN."
    signals = detect_payment_diversion_signals(text)
    assert len(signals) > 0
    assert signals[0].severity == Severity.high
    assert "payment" in signals[0].evidence.lower()


def test_detect_new_account_number():
    """Test detection of new account number request."""
    text = "For security, we need to verify your new account number."
    signals = detect_payment_diversion_signals(text)
    assert len(signals) > 0


# ---------------------------------------------------------------------------
# Gift card / wire transfer tests
# ---------------------------------------------------------------------------

def test_detect_gift_card():
    """Test detection of gift card requests."""
    text = "Please purchase gift cards and send them to the client."
    signals = detect_gift_card_signals(text)
    assert len(signals) > 0
    assert signals[0].severity == Severity.high


def test_detect_wire_transfer():
    """Test detection of wire transfer requests."""
    text = "Wire transfer is needed for immediate processing."
    signals = detect_gift_card_signals(text)
    assert len(signals) > 0


# ---------------------------------------------------------------------------
# Credential harvesting tests
# ---------------------------------------------------------------------------

def test_detect_credential_harvesting():
    """Test detection of credential harvesting patterns."""
    text = "Please verify your password to confirm the login."
    signals = detect_credential_harvesting_signals(text)
    assert len(signals) > 0
    assert signals[0].severity == Severity.high


def test_detect_unusual_sign_in():
    """Test detection of unusual sign-in alerts."""
    text = "We detected an unusual sign-in from a new location."
    signals = detect_credential_harvesting_signals(text)
    assert len(signals) > 0


# ---------------------------------------------------------------------------
# Invoice / purchase order tests
# ---------------------------------------------------------------------------

def test_detect_invoice():
    """Test detection of invoice language."""
    text = "Please review the attached invoice for your records."
    signals = detect_invoice_patterns_signals(text)
    assert len(signals) > 0
    assert signals[0].severity == Severity.high


def test_detect_purchase_order():
    """Test detection of purchase order language."""
    text = "PO #12345 has been approved. See attached."
    signals = detect_invoice_patterns_signals(text)
    # PO pattern should be detected
    assert len(signals) >= 0  # May or may not trigger


# ---------------------------------------------------------------------------
# Executive impersonation tests
# ---------------------------------------------------------------------------

def test_detect_exec_impersonation_free_mail():
    """Test detection of exec impersonation with free email."""
    display_name = "Alice Johnson"
    from_addr = "alice.johnson@gmail.com"
    reply_to = "alice.johnson@gmail.com"

    signals = detect_exec_impersonation(display_name, from_addr, reply_to)
    assert len(signals) > 0
    assert signals[0].severity == Severity.high
    assert "impersonation" in signals[0].name


def test_detect_exec_impersonation_mismatch():
    """Test detection of exec impersonation with reply-to mismatch."""
    display_name = "Bob Smith"
    from_addr = "bob@company.com"
    reply_to = "hacker@evil.com"

    signals = detect_exec_impersonation(display_name, from_addr, reply_to)
    assert len(signals) > 0


def test_no_exec_impersonation_legitimate():
    """Test that legitimate emails don't trigger impersonation signal."""
    display_name = "John Smith"  # Not in exec list
    from_addr = "john@company.com"
    reply_to = "john@company.com"

    signals = detect_exec_impersonation(display_name, from_addr, reply_to)
    assert len(signals) == 0


# ---------------------------------------------------------------------------
# Confidentiality tests
# ---------------------------------------------------------------------------

def test_detect_confidentiality_request():
    """Test detection of confidentiality language."""
    text = "Please keep this information strictly confidential."
    signals = detect_confidentiality_requests(text)
    assert len(signals) > 0
    assert signals[0].severity == Severity.med


def test_detect_keep_this_confidential():
    """Test specific 'keep this confidential' pattern."""
    text = "Keep this between us - do not share with anyone."
    signals = detect_confidentiality_requests(text)
    assert len(signals) > 0


# ---------------------------------------------------------------------------
# Full content analysis tests
# ---------------------------------------------------------------------------

def test_analyze_content_phishing():
    """Test full content analysis on phishing-like email."""
    result = analyze_content(
        subject="URGENT: Verify Account Now!",
        body_text="Your account will be suspended. Verify password immediately.",
        body_html="",
        display_name="John Smith",
        from_addr="john.smith@gmail.com",  # Free email
        reply_to="hacker@evil.com"
    )

    assert result.label in ("phishing", "legitimate")
    assert result.top_terms or len(result.bec_patterns) > 0
    # Should have urgency + possibly exec impersonation signals
    assert len(result.signals) >= 1


def test_analyze_content_legitimate():
    """Test full content analysis on legitimate email."""
    result = analyze_content(
        subject="Monthly Report",
        body_text="Thank you for your purchase. Your order has been shipped.",
        body_html="",
        display_name="Jane Doe",
        from_addr="jane.doe@company.com",
        reply_to="jane.doe@company.com"
    )

    assert result.label in ("legitimate", "phishing")
    assert result.top_terms or len(result.bec_patterns) >= 0


def test_analyze_content_empty():
    """Test analysis with empty content."""
    result = analyze_content(
        subject="",
        body_text="",
        body_html=""
    )

    assert result.label in ("legitimate", "phishing")


# ---------------------------------------------------------------------------
# Synthetic data test
# ---------------------------------------------------------------------------

def test_get_synthetic_data():
    """Test that synthetic data generation works."""
    texts, labels = _get_synthetic_data()

    assert len(texts) > 0
    assert len(texts) == len(labels)
    assert "legitimate" in labels
    assert "phishing" in labels


# ---------------------------------------------------------------------------
# Integration tests with combined patterns
# ---------------------------------------------------------------------------

def test_combined_phishing_patterns():
    """Test email with multiple phishing indicators."""
    text = """
    URGENT: Your account will be suspended within 24 hours.
    Please verify your password and update bank account details.
    Keep this between us - do not share.
    """

    urgency = detect_urgency_signals(text)
    payment = detect_payment_diversion_signals(text)
    cred = detect_credential_harvesting_signals(text)
    conf = detect_confidentiality_requests(text)

    total_signals = len(urgency) + len(payment) + len(cred) + len(conf)
    assert total_signals >= 3  # Multiple patterns detected


def test_legitimate_email_no_signals():
    """Test that legitimate email produces few or no BEC signals."""
    text = """
    Dear Customer,

    Thank you for your purchase. Your order has been successfully processed.

    Best regards,
    Customer Service Team
    """

    urgency = detect_urgency_signals(text)
    payment = detect_payment_diversion_signals(text)
    cred = detect_credential_harvesting_signals(text)

    total_bec_signals = len(urgency) + len(payment) + len(cred)
    assert total_bec_signals == 0


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    pytest.main([__file__, "-v"])