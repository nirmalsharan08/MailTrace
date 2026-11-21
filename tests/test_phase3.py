"""Phase 3 tests: origin trace + IP intel."""
from unittest.mock import patch

import pytest

from backend.app.analyzers.ipintel import (
    analyze_ip,
    is_tor_exit,
    load_tor_exits,
)
from backend.app.analyzers.ipintel import (
    is_private_ip as ipintel_is_private,
)
from backend.app.analyzers.origin import (
    analyze_origin,
    calculate_trace_confidence,
    check_helo_rdns_match,
    get_origin_summary,
    is_private_ip,
    is_trusted_relay,
    parse_received_header_full,
)
from backend.app.analyzers.parser import parse_eml_bytes

# ---------------------------------------------------------------------------
# Test fixtures
# ---------------------------------------------------------------------------

MULTI_HOP_EML = b"""Received: from mail.target.com (mail.target.com [192.0.2.1])
\tby mx.target.com with ESMTPS; Tue, 2 Jan 2024 12:00:00 +0000
Received: from mail.example.com (mail.example.com [198.51.100.1])
\tby mail.target.com with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000
Received: from sender.com (sender.com [203.0.113.1])
\tby mail.example.com with ESMTPS; Mon, 1 Jan 2024 09:00:00 +0000
From: Alice <alice@example.com>
To: Bob <bob@target.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-1@example.com>
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
"""

PRIVATE_HOPS_EML = b"""Received: from mail.target.com (mail.target.com [192.0.2.1])
\tby mx.target.com with ESMTPS; Tue, 2 Jan 2024 12:00:00 +0000
Received: from internal (internal [10.0.0.1])
\tby mail.target.com with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000
Received: from laptop (laptop [192.168.1.5])
\tby internal with ESMTPS; Mon, 1 Jan 2024 09:55:00 +0000
From: Alice <alice@example.com>
To: Bob <bob@target.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-2@example.com>
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
"""

FORGED_HOP_EML = b"""Received: from mail.target.com (mail.target.com [192.0.2.1])
\tby mx.target.com with ESMTPS; Tue, 2 Jan 2024 12:00:00 +0000
Received: from fake-helo.example.com (fake-helo.example.com [198.51.100.1])
\tby mail.target.com with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000
From: Alice <alice@example.com>
To: Bob <bob@target.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-3@example.com>
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
"""

IPV6_EML = b"""Received: from mail.target.com (mail.target.com [IPv6:2001:db8::1])
\tby mx.target.com with ESMTPS; Tue, 2 Jan 2024 12:00:00 +0000
Received: from mail.example.com (mail.example.com [IPv6:2001:db8::2])
\tby mail.target.com with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000
From: Alice <alice@example.com>
To: Bob <bob@target.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-4@example.com>
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
"""

SINGLE_HOP_EML = b"""Received: from mail.target.com (mail.target.com [192.0.2.1])
\tby mx.target.com with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000
From: Alice <alice@example.com>
To: Bob <bob@target.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-5@example.com>
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
"""

NO_RECEIVED_EML = b"""From: Alice <alice@example.com>
To: Bob <bob@target.com>
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <msg-6@example.com>
Return-Path: <alice@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Test
"""


# ---------------------------------------------------------------------------
# Origin tests
# ---------------------------------------------------------------------------

def test_parse_received_header_basic():
    header = (
        "from mail.example.com (mail.example.com [192.0.2.1]) by mx.target.com "
        "with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000"
    )
    parsed = parse_received_header_full(header)
    assert parsed["from_host"] == "mail.example.com"
    assert parsed["from_rdns"] == "mail.example.com [192.0.2.1]"
    assert parsed["from_ip"] == "192.0.2.1"
    assert parsed["by_host"] == "mx.target.com"
    assert parsed["protocol"] == "ESMTPS"
    assert parsed["timestamp"] is not None


def test_parse_received_header_ipv6():
    header = (
        "from mail.example.com (mail.example.com [IPv6:2001:db8::1]) by mx.target.com "
        "with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000"
    )
    parsed = parse_received_header_full(header)
    assert parsed["from_ip"] == "2001:db8::1"


def test_parse_received_header_no_parens():
    header = (
        "from sender.com [198.51.100.1] by mx.target.com "
        "with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000"
    )
    parsed = parse_received_header_full(header)
    assert parsed["from_host"] == "sender.com"
    assert parsed["from_ip"] == "198.51.100.1"


def test_is_private_ip():
    assert is_private_ip("10.0.0.1") is True
    assert is_private_ip("172.16.0.1") is True
    assert is_private_ip("192.168.1.1") is True
    assert is_private_ip("127.0.0.1") is True
    assert is_private_ip("169.254.0.1") is True
    assert is_private_ip("100.64.0.1") is True
    assert is_private_ip("::1") is True
    assert is_private_ip("fe80::1") is True
    assert is_private_ip("192.0.2.1") is False  # TEST-NET
    assert is_private_ip("198.51.100.1") is False  # TEST-NET
    assert is_private_ip("203.0.113.1") is False  # TEST-NET
    assert is_private_ip("8.8.8.8") is False


def test_is_trusted_relay():
    assert is_trusted_relay("mail.google.com") is True
    assert is_trusted_relay("mx.gmail.com") is True
    assert is_trusted_relay("outlook.com") is True
    assert is_trusted_relay("amazonses.com") is True
    assert is_trusted_relay("example.com") is False
    assert is_trusted_relay("") is False


def test_check_helo_rdns_match():
    # Matching
    assert check_helo_rdns_match(
        {"from_host": "mail.example.com", "from_rdns": "mail.example.com [192.0.2.1]"}
    ) is True
    # Subdomain match
    assert check_helo_rdns_match(
        {"from_host": "example.com", "from_rdns": "mail.example.com [192.0.2.1]"}
    ) is True
    # No match
    assert check_helo_rdns_match(
        {"from_host": "fake.com", "from_rdns": "real.com [192.0.2.1]"}
    ) is False
    # HELO is IP literal
    assert check_helo_rdns_match(
        {"from_host": "[192.0.2.1]", "from_rdns": "real.com [192.0.2.1]"}
    ) is False


def test_analyze_origin_multi_hop():
    email = parse_eml_bytes(MULTI_HOP_EML)
    result = analyze_origin(email)

    assert result["total_hops"] == 3
    assert len(result["hops"]) == 3
    # Hops should be in chronological order (oldest first)
    assert result["hops"][0]["from_ip"] == "203.0.113.1"  # sender.com
    assert result["hops"][1]["from_ip"] == "198.51.100.1"  # mail.example.com
    assert result["hops"][2]["from_ip"] == "192.0.2.1"    # mail.target.com


def test_analyze_origin_verified_vs_claimed():
    email = parse_eml_bytes(MULTI_HOP_EML)
    result = analyze_origin(email)

    # The last hop (mail.target.com) is trusted (it's our MX)
    # So its "from" claim (mail.example.com) should be verified
    # mail.example.com's "by" is mail.target.com (trusted) -> verified
    # sender.com's "by" is mail.example.com (not in trusted list) -> claimed
    assert result["origin_type"] in ("verified", "claimed")
    assert "verified_hops" in result
    assert "claimed_hops" in result


def test_analyze_origin_private_hops():
    email = parse_eml_bytes(PRIVATE_HOPS_EML)
    result = analyze_origin(email)

    assert result["total_hops"] == 3
    # Private hops should be marked
    private_count = sum(1 for h in result["hops"] if h["is_private"])
    assert private_count == 2  # 10.0.0.1 and 192.168.1.5


def test_analyze_origin_forged_hop():
    email = parse_eml_bytes(FORGED_HOP_EML)
    result = analyze_origin(email)

    # fake-helo.example.com doesn't match rDNS (no rDNS provided)
    # Should be marked suspicious
    hop = result["hops"][0]  # oldest = forged hop
    assert hop["suspicious"] is True


def test_analyze_origin_ipv6():
    email = parse_eml_bytes(IPV6_EML)
    result = analyze_origin(email)

    assert result["total_hops"] == 2
    assert result["hops"][0]["from_ip"] == "2001:db8::2"
    assert result["hops"][1]["from_ip"] == "2001:db8::1"


def test_analyze_origin_single_hop():
    email = parse_eml_bytes(SINGLE_HOP_EML)
    result = analyze_origin(email)

    assert result["total_hops"] == 1
    assert result["origin_hop"] is not None
    assert result["origin_hop"]["from_ip"] == "192.0.2.1"


def test_analyze_origin_no_received():
    email = parse_eml_bytes(NO_RECEIVED_EML)
    result = analyze_origin(email)

    assert result["total_hops"] == 0
    assert result["origin_type"] == "unknown"
    assert result["origin_hop"] is None


def test_calculate_trace_confidence():
    verified = [{"is_trusted": True}, {"helo_rdns_match": True}]
    claimed = [{"suspicious": False}]
    all_hops = verified + claimed

    conf = calculate_trace_confidence(verified, claimed, all_hops)
    assert 0.0 <= conf <= 1.0


def test_get_origin_summary():
    email = parse_eml_bytes(SINGLE_HOP_EML)
    result = analyze_origin(email)
    summary = get_origin_summary(result)

    assert summary["ip"] == "192.0.2.1"
    assert summary["type"] in ("verified", "claimed")
    assert 0.0 <= summary["confidence"] <= 1.0


# ---------------------------------------------------------------------------
# IP Intel tests
# ---------------------------------------------------------------------------

def test_ipintel_is_private():
    assert ipintel_is_private("10.0.0.1") is True
    assert ipintel_is_private("192.0.2.1") is False


def test_analyze_ip_private():
    result = analyze_ip("10.0.0.1")
    assert result["is_private"] is True
    assert result["flags"] == ["private"]


@patch("backend.app.analyzers.ipintel.geoip_lookup_offline")
@patch("backend.app.analyzers.ipintel.geoip_lookup_online")
def test_analyze_ip_offline_mode(mock_online, mock_offline):
    """In OFFLINE_MODE, should not call online API."""
    from backend.app.config import get_settings
    settings = get_settings()
    old_offline = settings.offline_mode
    settings.offline_mode = True

    try:
        mock_offline.return_value = {"country": "Test", "country_code": "TS", "source": "geolite2_city"}
        mock_online.return_value = None

        result = analyze_ip("192.0.2.1")
        assert result["is_private"] is False
        assert "geo" in result
        mock_online.assert_not_called()
    finally:
        settings.offline_mode = old_offline


def test_load_tor_exits():
    """Test Tor exit list loading (uses file if exists)."""
    exits = load_tor_exits()
    assert isinstance(exits, set)


def test_is_tor_exit():
    """Test Tor exit check."""
    # 192.0.2.1 is TEST-NET, not a Tor exit
    assert is_tor_exit("192.0.2.1") is False


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    pytest.main([__file__, "-v"])
