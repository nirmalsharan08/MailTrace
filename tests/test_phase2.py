"""Phase 2 tests: authentication (SPF/DKIM/DMARC) with mocked DNS."""
from unittest.mock import MagicMock, patch

import pytest

from backend.app.analyzers.auth import (
    analyze_auth,
    check_dkim,
    check_dmarc,
    check_spf,
    domains_align,
    get_organizational_domain,
    parse_auth_results_header,
    parse_dmarc_record,
)
from backend.app.analyzers.parser import parse_eml_bytes

# ---------------------------------------------------------------------------
# Test fixtures
# ---------------------------------------------------------------------------

SIMPLE_EML = b"""From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-1@example.com>
Return-Path: <alice@example.com>
Received: from mail.example.com (mail.example.com [192.0.2.1])
	by mx.target.com with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Hello
"""

SPOOFED_EML = b"""From: CEO <ceo@company.com>
To: Victim <victim@target.com>
Subject: Urgent Wire
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-2@company.com>
Return-Path: <attacker@evil.com>
Received: from attacker.com (attacker.com [198.51.100.1])
	by mx.target.com with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Wire money
"""

DKIM_SIGNED_EML = b"""From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: Test DKIM
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-3@example.com>
Return-Path: <alice@example.com>
DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=selector1; \
    h=from:to:subject:date; \
    bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=test
Received: from mail.example.com (mail.example.com [192.0.2.1])
	by mx.target.com with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
"""

AUTH_RESULTS_EML = b"""From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-4@example.com>
Return-Path: <alice@example.com>
Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=alice@example.com; \
    dkim=pass header.d=example.com; dmarc=pass header.from=example.com
Received: from mail.example.com (mail.example.com [192.0.2.1])
	by mx.target.com with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
"""

MISSING_HEADERS_EML = b"""From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-5@example.com>
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
"""


# ---------------------------------------------------------------------------
# Helper tests
# ---------------------------------------------------------------------------

def test_get_organizational_domain():
    assert get_organizational_domain("mail.example.com") == "example.com"
    assert get_organizational_domain("sub.mail.example.co.uk") == "example.co.uk"
    assert get_organizational_domain("example.com") == "example.com"
    assert get_organizational_domain("") == ""


def test_domains_align():
    assert domains_align("example.com", "example.com") is True
    assert domains_align("mail.example.com", "example.com") is True  # relaxed
    assert domains_align("example.com", "example.com", mode="strict") is True
    assert domains_align("mail.example.com", "example.com", mode="strict") is False
    assert domains_align("", "example.com") is False


def test_parse_dmarc_record():
    rec = 'v=DMARC1; p=reject; sp=quarantine; pct=100; adkim=r; aspf=r; rua=mailto:dmarc@example.com'
    parsed = parse_dmarc_record(rec)
    assert parsed["p"] == "reject"
    assert parsed["sp"] == "quarantine"
    assert parsed["pct"] == "100"
    assert parsed["adkim"] == "r"
    assert parsed["aspf"] == "r"


def test_parse_auth_results_header():
    header = ("mx.example.com; spf=pass smtp.mailfrom=alice@example.com; "
              "dkim=pass header.d=example.com; dmarc=pass header.from=example.com")
    parsed = parse_auth_results_header(header)
    assert parsed["authserv_id"] == "mx.example.com"
    assert parsed["methods"]["spf"] == "pass"
    assert parsed["methods"]["dkim"] == "pass"
    assert parsed["methods"]["dmarc"] == "pass"
    assert parsed["smtp_mailfrom"] == "alice@example.com"
    assert parsed["header_d"] == "example.com"


# ---------------------------------------------------------------------------
# SPF tests with mocked DNS
# ---------------------------------------------------------------------------

@patch("backend.app.analyzers.auth.spf.check2")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_check_spf_pass(mock_offline, mock_check2):
    mock_offline.return_value = False
    mock_check2.return_value = ("pass", "SPF Pass")
    result, details = check_spf("192.0.2.1", "alice@example.com", "mail.example.com")
    assert result == "pass"
    assert details["ip"] == "192.0.2.1"
    assert details["sender"] == "alice@example.com"


@patch("backend.app.analyzers.auth.spf.check2")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_check_spf_fail(mock_offline, mock_check2):
    mock_offline.return_value = False
    mock_check2.return_value = ("fail", "SPF Fail")
    result, details = check_spf("198.51.100.1", "attacker@evil.com", "attacker.com")
    assert result == "fail"


@patch("backend.app.analyzers.auth.spf.check2")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_check_spf_softfail(mock_offline, mock_check2):
    mock_offline.return_value = False
    mock_check2.return_value = ("softfail", "SPF Softfail")
    result, details = check_spf("203.0.113.1", "user@domain.com", "mail.domain.com")
    assert result == "softfail"


@patch("backend.app.analyzers.auth.spf.check2")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_check_spf_none(mock_offline, mock_check2):
    mock_offline.return_value = False
    mock_check2.return_value = ("none", "No SPF Record")
    result, details = check_spf("192.0.2.1", "user@nospf.com", "mail.nospf.com")
    assert result == "none"


# ---------------------------------------------------------------------------
# DKIM tests with mocked dkimpy
# ---------------------------------------------------------------------------

@patch("backend.app.analyzers.auth.dkim.DKIM")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_check_dkim_pass(mock_offline, mock_dkim_class):
    mock_offline.return_value = False
    # Mock DKIM class
    mock_dkim = MagicMock()
    mock_dkim.present.return_value = True
    mock_dkim.verify.return_value = True
    mock_dkim.domain = b"example.com"
    mock_dkim.selector = b"selector1"
    mock_dkim_class.return_value = mock_dkim

    result, details = check_dkim(SIMPLE_EML)
    assert result == "pass"
    assert details["domain"] == "example.com"
    assert details["selector"] == "selector1"


@patch("backend.app.analyzers.auth.dkim.DKIM")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_check_dkim_fail(mock_offline, mock_dkim_class):
    mock_offline.return_value = False
    mock_dkim = MagicMock()
    mock_dkim.present.return_value = True
    mock_dkim.verify.return_value = False
    mock_dkim.domain = b"example.com"
    mock_dkim.selector = b"selector1"
    mock_dkim_class.return_value = mock_dkim

    result, details = check_dkim(SIMPLE_EML)
    assert result == "fail"


@patch("backend.app.analyzers.auth.dkim.DKIM")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_check_dkim_none(mock_offline, mock_dkim_class):
    mock_offline.return_value = False
    mock_dkim = MagicMock()
    mock_dkim.present.return_value = False
    mock_dkim_class.return_value = mock_dkim

    result, details = check_dkim(MISSING_HEADERS_EML)
    assert result == "none"  # no signature = none


# ---------------------------------------------------------------------------
# DMARC tests with mocked DNS
# ---------------------------------------------------------------------------

@patch("backend.app.analyzers.auth.dns_txt_cached")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_check_dmarc_pass_policy(mock_offline, mock_txt):
    mock_offline.return_value = False
    mock_txt.return_value = ['v=DMARC1; p=reject; sp=quarantine; pct=100']
    result, details = check_dmarc("example.com")
    assert result == "reject"
    assert details["policy"] == "reject"
    assert details["subdomain_policy"] == "quarantine"


@patch("backend.app.analyzers.auth.dns_txt_cached")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_check_dmarc_none_policy(mock_offline, mock_txt):
    mock_offline.return_value = False
    mock_txt.return_value = ['v=DMARC1; p=none']
    result, details = check_dmarc("example.com")
    assert result == "none"
    assert details["policy"] == "none"


@patch("backend.app.analyzers.auth.dns_txt_cached")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_check_dmarc_no_record(mock_offline, mock_txt):
    mock_offline.return_value = False
    mock_txt.return_value = []
    result, details = check_dmarc("nodmarc.com")
    assert result == "none"
    assert details["record"] == "not_found"


# ---------------------------------------------------------------------------
# Full analyze_auth tests
# ---------------------------------------------------------------------------

@patch("backend.app.analyzers.auth.spf.check2")
@patch("backend.app.analyzers.auth.dkim.DKIM")
@patch("backend.app.analyzers.auth.dns_txt_cached")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_analyze_auth_spf_pass_dkim_pass_dmarc_pass(mock_offline, mock_txt, mock_dkim_class, mock_spf):
    """SPF pass + DKIM pass + DMARC pass -> all aligned"""
    mock_offline.return_value = False
    mock_spf.return_value = ("pass", "SPF Pass")

    mock_dkim = MagicMock()
    mock_dkim.present.return_value = True
    mock_dkim.verify.return_value = True
    mock_dkim.domain = b"example.com"
    mock_dkim.selector = b"selector1"
    mock_dkim_class.return_value = mock_dkim

    mock_txt.return_value = ['v=DMARC1; p=reject']

    email = parse_eml_bytes(SIMPLE_EML)
    res = analyze_auth(email, SIMPLE_EML)

    assert res.spf == "pass"
    assert res.dkim == "pass"
    assert res.dmarc == "pass"
    assert res.spf_aligned is True
    assert res.dkim_aligned is True
    assert res.dmarc_policy == "reject"


@patch("backend.app.analyzers.auth.spf.check2")
@patch("backend.app.analyzers.auth.dkim.DKIM")
@patch("backend.app.analyzers.auth.dns_txt_cached")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_analyze_auth_spf_fail_dkim_fail_dmarc_fail(mock_offline, mock_txt, mock_dkim_class, mock_spf):
    """SPF fail + DKIM fail + DMARC reject -> fail"""
    mock_offline.return_value = False
    mock_spf.return_value = ("fail", "SPF Fail")

    mock_dkim = MagicMock()
    mock_dkim.present.return_value = True
    mock_dkim.verify.return_value = False
    mock_dkim.domain = b"evil.com"
    mock_dkim.selector = b"selector1"
    mock_dkim_class.return_value = mock_dkim

    mock_txt.return_value = ['v=DMARC1; p=reject']

    email = parse_eml_bytes(SPOOFED_EML)
    res = analyze_auth(email, SPOOFED_EML)

    assert res.spf == "fail"
    assert res.dkim == "fail"
    assert res.dmarc == "fail"
    assert res.spf_aligned is False  # evil.com vs company.com
    assert res.dkim_aligned is False


@patch("backend.app.analyzers.auth.spf.check2")
@patch("backend.app.analyzers.auth.dkim.DKIM")
@patch("backend.app.analyzers.auth.dns_txt_cached")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_analyze_auth_spf_pass_misaligned(mock_offline, mock_txt, mock_dkim_class, mock_spf):
    """SPF pass but misaligned (different domain) -> dmarc fail if policy=reject"""
    mock_offline.return_value = False
    mock_spf.return_value = ("pass", "SPF Pass")

    mock_dkim = MagicMock()
    mock_dkim.present.return_value = True
    mock_dkim.verify.return_value = False
    mock_dkim.domain = b"evil.com"
    mock_dkim.selector = b"selector1"
    mock_dkim_class.return_value = mock_dkim

    mock_txt.return_value = ['v=DMARC1; p=reject']

    # From: company.com, Return-Path: evil.com but SPF passes for evil.com
    email = parse_eml_bytes(SPOOFED_EML)
    res = analyze_auth(email, SPOOFED_EML)

    assert res.spf == "pass"
    assert res.spf_aligned is False  # evil.com vs company.com
    assert res.dmarc == "fail"  # policy=reject but not aligned


@patch("backend.app.analyzers.auth.spf.check2")
@patch("backend.app.analyzers.auth.dkim.DKIM")
@patch("backend.app.analyzers.auth.dns_txt_cached")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_analyze_auth_dkim_aligned_saves_dmarc(mock_offline, mock_txt, mock_dkim_class, mock_spf):
    """DKIM aligned pass saves DMARC even if SPF fails"""
    mock_offline.return_value = False
    mock_spf.return_value = ("fail", "SPF Fail")

    mock_dkim = MagicMock()
    mock_dkim.present.return_value = True
    mock_dkim.verify.return_value = True
    mock_dkim.domain = b"company.com"
    mock_dkim.selector = b"selector1"
    mock_dkim_class.return_value = mock_dkim

    mock_txt.return_value = ['v=DMARC1; p=reject']

    email = parse_eml_bytes(SPOOFED_EML)
    # Manually fix from_addr to match DKIM domain
    email.from_addr = "ceo@company.com"
    email.return_path = "attacker@evil.com"

    res = analyze_auth(email, SPOOFED_EML)

    assert res.spf == "fail"
    assert res.dkim == "pass"
    assert res.dkim_aligned is True
    assert res.dmarc == "pass"  # DKIM aligned pass


@patch("backend.app.analyzers.auth.spf.check2")
@patch("backend.app.analyzers.auth.dkim.DKIM")
@patch("backend.app.analyzers.auth.dns_txt_cached")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_analyze_auth_offline_mode(mock_offline, mock_txt, mock_dkim_class, mock_spf):
    """OFFLINE_MODE should skip network calls"""
    mock_offline.return_value = True

    email = parse_eml_bytes(SIMPLE_EML)
    res = analyze_auth(email, SIMPLE_EML)

    assert res.spf == "none"
    assert res.dkim == "none"
    assert res.dmarc == "none"
    has_offline = ("offline_mode" in e for e in res.errors)
    has_offline_details = any("offline_mode" in str(d) for d in res.details.values())
    assert has_offline or has_offline_details


@patch("backend.app.analyzers.auth.spf.check2")
@patch("backend.app.analyzers.auth.dkim.DKIM")
@patch("backend.app.analyzers.auth.dns_txt_cached")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_analyze_auth_parses_existing_auth_results(mock_offline, mock_txt, mock_dkim_class, mock_spf):
    """Should parse existing Authentication-Results header"""
    mock_offline.return_value = False
    mock_spf.return_value = ("pass", "SPF Pass")

    mock_dkim = MagicMock()
    mock_dkim.present.return_value = True
    mock_dkim.verify.return_value = True
    mock_dkim.domain = b"example.com"
    mock_dkim.selector = b"s1"
    mock_dkim_class.return_value = mock_dkim

    mock_txt.return_value = ['v=DMARC1; p=reject']

    email = parse_eml_bytes(AUTH_RESULTS_EML)
    res = analyze_auth(email, AUTH_RESULTS_EML)

    assert res.auth_results_header != ""
    assert res.auth_results_parsed["methods"]["spf"] == "pass"
    assert res.auth_results_parsed["methods"]["dkim"] == "pass"
    assert res.auth_results_parsed["methods"]["dmarc"] == "pass"


# ---------------------------------------------------------------------------
# Signals tests
# ---------------------------------------------------------------------------

@patch("backend.app.analyzers.auth.spf.check2")
@patch("backend.app.analyzers.auth.dkim.DKIM")
@patch("backend.app.analyzers.auth.dns_txt_cached")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_signals_spf_fail(mock_offline, mock_txt, mock_dkim_class, mock_spf):
    mock_offline.return_value = False
    mock_spf.return_value = ("fail", "SPF Fail")

    mock_dkim = MagicMock()
    mock_dkim.present.return_value = True
    mock_dkim.verify.return_value = False
    mock_dkim.domain = b"evil.com"
    mock_dkim.selector = b"selector1"
    mock_dkim_class.return_value = mock_dkim

    mock_txt.return_value = ['v=DMARC1; p=none']

    email = parse_eml_bytes(SPOOFED_EML)
    res = analyze_auth(email, SPOOFED_EML)

    names = [s.name for s in res.signals]
    assert "spf_fail" in names
    assert "spf_misaligned" in names


@patch("backend.app.analyzers.auth.spf.check2")
@patch("backend.app.analyzers.auth.dkim.DKIM")
@patch("backend.app.analyzers.auth.dns_txt_cached")
@patch("backend.app.analyzers.auth._is_offline_mode")
def test_signals_dkim_fail(mock_offline, mock_txt, mock_dkim_class, mock_spf):
    mock_offline.return_value = False
    mock_spf.return_value = ("pass", "SPF Pass")

    mock_dkim = MagicMock()
    mock_dkim.present.return_value = True
    mock_dkim.verify.return_value = False
    mock_dkim.domain = b"example.com"
    mock_dkim.selector = b"selector1"
    mock_dkim_class.return_value = mock_dkim

    mock_txt.return_value = ['v=DMARC1; p=none']

    email = parse_eml_bytes(SIMPLE_EML)
    res = analyze_auth(email, SIMPLE_EML)

    names = [s.name for s in res.signals]
    assert "dkim_fail" in names


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
