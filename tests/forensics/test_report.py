"""Tests for forensic PDF report generation."""

import io

import pytest

from backend.app.forensics.report import ReportGenerator, generate_pdf_report

# Try to import pdf text extraction
try:
    from pypdf import PdfReader
    HAS_PYPDF = True
except ImportError:
    HAS_PYPDF = False


def extract_pdf_text(pdf_bytes: bytes) -> str:
    """Extract text from PDF bytes."""
    if not HAS_PYPDF:
        # Fallback: try to find text in raw bytes
        try:
            return pdf_bytes.decode("latin-1")
        except Exception:
            return ""
    reader = PdfReader(io.BytesIO(pdf_bytes))
    text = ""
    for page in reader.pages:
        text += page.extract_text() or ""
    return text


@pytest.fixture
def sample_email_detail():
    """Sample email detail data."""
    return {
        "sha256": "abc123" * 10 + "de",
        "id": "1",
        "verdict": "high-risk",
        "risk_score": 91,
        "confidence": 0.85,
        "summary": "Bank lookalike phishing detected with urgency language",
        "subject": "Urgent: Verify your account immediately",
        "from_addr": "security@bank-secure-login.com",
        "received_at": "2024-01-15T10:00:00Z",
        "campaign_id": 1,
    }


@pytest.fixture
def sample_analysis_response():
    """Sample analysis response data."""
    return {
        "signals": [
            {
                "name": "Lookalike domain detected",
                "severity": "high",
                "weight": 1.0,
                "evidence": "Domain 'bank-secure-login.com' is a lookalike of 'bankofamerica.com'",
                "category": "domain",
            },
            {
                "name": "SPF fail",
                "severity": "high",
                "weight": 1.0,
                "evidence": "SPF check failed: no valid SPF record",
                "category": "auth",
            },
            {
                "name": "Urgency language detected",
                "severity": "med",
                "weight": 0.6,
                "evidence": "Contains 'urgent', 'immediately', 'verify'",
                "category": "content",
            },
        ],
        "auth_result": {
            "spf": "fail",
            "dkim": "fail",
            "dmarc": "reject",
            "spf_aligned": False,
            "dkim_aligned": False,
        },
        "hops": [
            {
                "index": 0,
                "from_host": "mail-oi160.smtp-out.neustar.com",
                "from_ip": "203.0.113.50",
                "by_host": "mail.example.com",
                "timestamp": "2024-01-15T10:05:00Z",
                "is_private": False,
                "is_trusted": True,
                "geo": {"country": "US", "asn": "AS12345", "asn_org": "Example ISP"},
                "is_tor_exit": False,
                "is_vpn_proxy": False,
                "is_cloud": False,
            },
        ],
        "ip_intel": [
            {
                "ip": "203.0.113.50",
                "geo": {
                    "country": "US",
                    "country_code": "US",
                    "region": "California",
                    "city": "San Francisco",
                },
                "asn": "AS12345",
                "asn_org": "Example ISP",
                "confidence": 0.9,
                "is_tor_exit": False,
                "is_vpn_proxy": False,
                "is_cloud": False,
            },
        ],
        "domain_intel": [
            {
                "domain": "bank-secure-login.com",
                "age_days": 15,
                "registrar": "Privacy Protect LLC",
                "is_lookalike": True,
                "lookalike_match": "bankofamerica.com",
            },
        ],
        "url_results": [
            {
                "url": "http://bank-secure-login.com/verify",
                "domain": "bank-secure-login.com",
                "anchor_text": "Verify Account",
                "is_suspicious": True,
            },
        ],
        "attachments": [],
        "parsed": {
            "return_path": "security@bank-secure-login.com",
            "reply_to": "support@bank-secure-login.com",
        },
        "raw_headers": (
            "From: security@bank-secure-login.com\n"
            "To: victim@example.com\n"
            "Subject: Urgent: Verify your account\n\n"
            "This is a test email."
        ),
        "ml_result": {
            "label": "phishing",
            "probabilities": {"phishing": 0.92, "spam": 0.05, "legitimate": 0.03},
            "top_terms": ["verify", "account", "urgent", "password"],
        },
        "bec_patterns": ["urgency language", "credential harvesting"],
        "campaign_id": 1,
    }


@pytest.fixture
def sample_audit_log():
    """Sample audit log entries."""
    return [
        {
            "id": 1,
            "ts": "2024-01-15T10:01:00Z",
            "actor": "system",
            "action": "email_ingest",
            "email_id": "1",
            "prev_hash": "0" * 64,
            "entry_hash": "abc123" * 5 + "d",
        },
        {
            "id": 2,
            "ts": "2024-01-15T10:02:00Z",
            "actor": "analyzer",
            "action": "analysis_complete",
            "email_id": "1",
            "prev_hash": "abc123" * 5 + "d",
            "entry_hash": "def456" * 5 + "a",
        },
    ]


@pytest.fixture
def generator():
    """Create a report generator instance."""
    return ReportGenerator()


class TestReportGenerator:
    """Tests for ReportGenerator class."""

    def test_generate_pdf_returns_bytes(
        self, generator, sample_email_detail, sample_analysis_response, sample_audit_log
    ):
        """Test that PDF generation returns valid bytes."""
        pdf_bytes = generator.generate(
            sample_email_detail,
            sample_analysis_response,
            sample_audit_log,
            sample_email_detail["sha256"],
        )

        assert isinstance(pdf_bytes, bytes)
        assert len(pdf_bytes) > 0
        # PDF header
        assert pdf_bytes[:4] == b"%PDF"

    def test_generate_pdf_has_cover_page(
        self, generator, sample_email_detail, sample_analysis_response, sample_audit_log
    ):
        """Test that PDF contains cover page elements."""
        pdf_bytes = generator.generate(
            sample_email_detail,
            sample_analysis_response,
            sample_audit_log,
            sample_email_detail["sha256"],
        )

        content = extract_pdf_text(pdf_bytes)
        assert "FORENSIC ANALYSIS REPORT" in content or "Cover" in content.lower() or "Case ID" in content

    def test_generate_pdf_has_verdict(
        self, generator, sample_email_detail, sample_analysis_response, sample_audit_log
    ):
        """Test that PDF contains verdict information."""
        pdf_bytes = generator.generate(
            sample_email_detail,
            sample_analysis_response,
            sample_audit_log,
            sample_email_detail["sha256"],
        )

        content = extract_pdf_text(pdf_bytes)
        assert "high-risk" in content.lower() or "VERDICT" in content

    def test_generate_pdf_has_auth_results(
        self, generator, sample_email_detail, sample_analysis_response, sample_audit_log
    ):
        """Test that PDF contains authentication results."""
        pdf_bytes = generator.generate(
            sample_email_detail,
            sample_analysis_response,
            sample_audit_log,
            sample_email_detail["sha256"],
        )

        content = extract_pdf_text(pdf_bytes)
        assert "SPF" in content or "DKIM" in content or "DMARC" in content

    def test_generate_pdf_has_disclaimer(
        self, generator, sample_email_detail, sample_analysis_response, sample_audit_log
    ):
        """Test that PDF contains the legal disclaimer."""
        pdf_bytes = generator.generate(
            sample_email_detail,
            sample_analysis_response,
            sample_audit_log,
            sample_email_detail["sha256"],
        )

        content = extract_pdf_text(pdf_bytes)
        assert "probabilistic" in content.lower() or "attribution" in content.lower()

    def test_generate_pdf_with_legitimate_email(self, generator):
        """Test PDF generation for legitimate email."""
        email_detail = {
            "sha256": "def" * 10 + "789",
            "id": "2",
            "verdict": "legitimate",
            "risk_score": 5,
            "confidence": 0.95,
            "summary": "Clean corporate email, passed all authentication checks",
            "subject": "Quarterly Report",
            "from_addr": "john.doe@company.com",
            "received_at": "2024-01-15T14:00:00Z",
        }

        analysis = {
            "signals": [],
            "auth_result": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            "hops": [],
            "ip_intel": [],
            "domain_intel": [],
            "url_results": [],
            "attachments": [],
            "parsed": {"return_path": "john.doe@company.com"},
            "raw_headers": "From: john.doe@company.com\nSubject: Quarterly Report\n\nAnnual report attached.",
        }

        pdf_bytes = generator.generate(email_detail, analysis, [], email_detail["sha256"])

        assert isinstance(pdf_bytes, bytes)
        assert len(pdf_bytes) > 0

    def test_generate_pdf_handles_missing_data(self, generator):
        """Test PDF generation gracefully handles missing optional data."""
        email_detail = {
            "sha256": "test" * 10,
            "id": "3",
            "verdict": "unknown",
            "risk_score": 50,
            "confidence": 0.5,
        }

        analysis = {}  # Minimal data

        pdf_bytes = generator.generate(email_detail, analysis, [], email_detail["sha256"])

        assert isinstance(pdf_bytes, bytes)
        assert len(pdf_bytes) > 0


class TestGeneratePdfReport:
    """Tests for the generate_pdf_report convenience function."""

    def test_generate_pdf_report_returns_bytes(
        self, generator, sample_email_detail, sample_analysis_response, sample_audit_log
    ):
        """Test convenience function returns valid PDF."""
        pdf_bytes = generate_pdf_report(
            sample_email_detail,
            sample_analysis_response,
            sample_audit_log,
            sample_email_detail["sha256"],
        )

        assert isinstance(pdf_bytes, bytes)
        assert pdf_bytes[:4] == b"%PDF"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
