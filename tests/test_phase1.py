"""Phase 1 tests: parser + header forensics using hand-written .eml strings."""
import pytest

from backend.app.analyzers.headers import analyze_headers
from backend.app.analyzers.parser import parse_eml_bytes

# ---------------------------------------------------------------------------
# Test fixtures: hand-written .eml strings
# ---------------------------------------------------------------------------

LEGIT_EML = b"""From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: Hello
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-1@example.com>
Return-Path: <alice@example.com>
Reply-To: alice@example.com
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"
X-Mailer: Thunderbird

Hello Bob,
This is a test email.
"""

SPOOF_RETURN_PATH_EML = b"""From: CEO <ceo@company.com>
To: Victim <victim@target.com>
Subject: Urgent Wire Transfer
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-2@company.com>
Return-Path: <attacker@evil.com>
Reply-To: attacker@evil.com
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Please wire $50000 immediately.
"""

DISPLAY_NAME_BRAND_EML = b"""From: "Microsoft Security" <security@random-domain.xyz>
To: User <user@example.com>
Subject: Your account is compromised
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-3@random-domain.xyz>
Return-Path: <security@random-domain.xyz>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Verify your password now.
"""

MESSAGE_ID_MISMATCH_EML = b"""From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-4@different-domain.net>
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
"""

DATE_FUTURE_EML = b"""From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: Test
Date: Mon, 1 Jan 2030 10:00:00 +0000
Message-ID: <msg-5@example.com>
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
"""

RECEIVED_BACKWARD_EML = b"""Received: from mail.example.com (mail.example.com [192.0.2.1])
\tby mx.target.com with ESMTPS; Tue, 2 Jan 2024 12:00:00 +0000
Received: from sender.com (sender.com [198.51.100.1])
\tby mail.example.com with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000
From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-6@example.com>
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
"""

FEW_RECEIVED_GMAIL_EML = b"""Received: from mail.target.com (mail.target.com [192.0.2.1])
\tby mx.target.com with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000
From: "Google Security" <security@gmail.com>
To: User <user@target.com>
Subject: Security Alert
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-7@gmail.com>
Return-Path: <security@gmail.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Alert
"""

MULTIPLE_FROM_EML = b"""From: Alice <alice@example.com>
From: Attacker <attacker@evil.com>
To: Bob <bob@example.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-8@example.com>
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
"""

# Test header injection: multiple From headers
HEADER_INJECTION_EML = b"""From: Alice <alice@example.com>
From: Attacker <attacker@evil.com>
To: Bob <bob@example.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-9@example.com>
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
"""

BULK_MAILER_EML = b"""From: Marketing <marketing@company.com>
To: Customer <customer@example.com>
Subject: Newsletter
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-10@company.com>
Return-Path: <marketing@company.com>
X-Mailer: PHPMailer 6.5.0
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Buy now!
"""

FREEMAIL_CEO_EML = b"""From: "John Smith CEO" <john.smith@gmail.com>
To: Finance <finance@company.com>
Subject: Urgent Wire Transfer
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-11@gmail.com>
Return-Path: <john.smith@gmail.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Wire $100000 to new account immediately.
"""

REPLY_TO_MISMATCH_EML = b"""From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-12@example.com>
Return-Path: <alice@example.com>
Reply-To: reply@different-domain.net
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
"""

HTML_LINKS_EML = b"""From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: Test with links
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-13@example.com>
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Click <a href="http://evil.com/login">here</a> to login</p>
<p>Also visit https://bit.ly/short</p>
<p>Bare URL: http://bare.example.com/path</p>
</body></html>
"""

ATTACHMENT_EML = b"""From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: Test with attachment
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-14@example.com>
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="boundary123"

--boundary123
Content-Type: text/plain; charset="utf-8"

Test body

--boundary123
Content-Type: application/pdf; name="invoice.pdf"
Content-Disposition: attachment; filename="invoice.pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjQKJcfsj6IKMSAwIG9iago=
--boundary123--
"""


# ---------------------------------------------------------------------------
# Parser tests
# ---------------------------------------------------------------------------

def test_parse_basic_headers():
    email = parse_eml_bytes(LEGIT_EML)
    assert email.from_addr == "alice@example.com"
    assert email.from_display == "Alice"
    assert email.subject == "Hello"
    assert email.return_path == "alice@example.com"
    assert email.reply_to == "alice@example.com"
    assert email.message_id == "msg-1@example.com"
    assert len(email.received) == 0  # no Received headers in this simple email


def test_parse_html_links():
    email = parse_eml_bytes(HTML_LINKS_EML)
    assert email.body_html != ""
    assert len(email.links) >= 3
    urls = [lnk["url"] for lnk in email.links]
    assert "http://evil.com/login" in urls
    assert "https://bit.ly/short" in urls
    assert "http://bare.example.com/path" in urls
    # Check shortener flag
    shortener_links = [lnk for lnk in email.links if "shortener" in lnk["flags"]]
    assert len(shortener_links) >= 1


def test_parse_attachment_metadata():
    email = parse_eml_bytes(ATTACHMENT_EML)
    assert len(email.attachments) == 1
    att = email.attachments[0]
    assert att["filename"] == "invoice.pdf"
    assert att["content_type"] == "application/pdf"
    assert att["size"] > 0
    assert len(att["sha256"]) == 64  # SHA-256 hex
    assert "dangerous_ext" not in " ".join(att["flags"])  # .pdf not dangerous


def test_sha256_computed():
    email = parse_eml_bytes(LEGIT_EML)
    assert len(email.sha256) == 64
    assert email.raw_size == len(LEGIT_EML)


# ---------------------------------------------------------------------------
# Header forensics tests (section 6.1)
# ---------------------------------------------------------------------------

def test_from_returnpath_mismatch():
    email = parse_eml_bytes(SPOOF_RETURN_PATH_EML)
    res = analyze_headers(email)
    names = [s.name for s in res.signals]
    assert "from_returnpath_mismatch" in names
    assert "from_replyto_mismatch" in names


def test_display_name_brand_mismatch():
    email = parse_eml_bytes(DISPLAY_NAME_BRAND_EML)
    res = analyze_headers(email)
    names = [s.name for s in res.signals]
    assert "display_name_brand_mismatch" in names


def test_display_name_email_mismatch():
    email = parse_eml_bytes(b"""From: "Alice <attacker@evil.com>" <alice@example.com>
To: Bob <bob@example.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg@example.com>
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
""")
    res = analyze_headers(email)
    names = [s.name for s in res.signals]
    assert "display_name_email_mismatch" in names


def test_message_id_domain_mismatch():
    email = parse_eml_bytes(MESSAGE_ID_MISMATCH_EML)
    res = analyze_headers(email)
    names = [s.name for s in res.signals]
    assert "message_id_domain_mismatch" in names


def test_message_id_missing():
    email = parse_eml_bytes(b"""From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
""")
    res = analyze_headers(email)
    names = [s.name for s in res.signals]
    assert "message_id_missing" in names


def test_date_future():
    email = parse_eml_bytes(DATE_FUTURE_EML)
    res = analyze_headers(email)
    names = [s.name for s in res.signals]
    assert "date_future" in names


def test_received_timestamps_backward():
    email = parse_eml_bytes(RECEIVED_BACKWARD_EML)
    res = analyze_headers(email)
    assert res.received_backward is True
    names = [s.name for s in res.signals]
    assert "received_timestamps_backward" in names


def test_few_received_headers_big_provider():
    email = parse_eml_bytes(FEW_RECEIVED_GMAIL_EML)
    res = analyze_headers(email)
    names = [s.name for s in res.signals]
    assert "too_few_received_headers" in names


def test_multiple_from_headers():
    email = parse_eml_bytes(MULTIPLE_FROM_EML)
    res = analyze_headers(email)
    names = [s.name for s in res.signals]
    assert "multiple_from_headers" in names


def test_header_injection_newline():
    # This tests multiple From headers (one form of header injection)
    email = parse_eml_bytes(HEADER_INJECTION_EML)
    res = analyze_headers(email)
    names = [s.name for s in res.signals]
    assert "multiple_from_headers" in names


def test_bulk_mailer_detected():
    email = parse_eml_bytes(BULK_MAILER_EML)
    res = analyze_headers(email)
    assert res.bulk_mailer_detected is True
    names = [s.name for s in res.signals]
    assert "bulk_mailer_detected" in names


def test_freemail_corporate_impersonation():
    email = parse_eml_bytes(FREEMAIL_CEO_EML)
    res = analyze_headers(email)
    assert res.free_mail_spoof is True
    names = [s.name for s in res.signals]
    assert "freemail_corporate_impersonation" in names


def test_reply_to_mismatch():
    email = parse_eml_bytes(REPLY_TO_MISMATCH_EML)
    res = analyze_headers(email)
    names = [s.name for s in res.signals]
    assert "from_replyto_mismatch" in names


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    pytest.main([__file__, "-v"])
