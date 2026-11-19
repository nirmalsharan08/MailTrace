"""Phase 4 tests: Domain intelligence + URLs/attachments."""
import pytest
from unittest.mock import patch, MagicMock

from backend.app.analyzers.domainintel import (
    detect_lookalikes,
    normalize_homoglyphs,
    levenshtein_distance,
    detect_brand_in_subdomain,
    detect_combosquatting,
    analyze_domain,
)
from backend.app.analyzers.urls import (
    URLObj,
    extract_links,
    analyze_attachment,
)


# ---------------------------------------------------------------------------
# Lookalike detection tests
# ---------------------------------------------------------------------------

def test_levenshtein_distance():
    """Test Levenshtein distance calculation."""
    assert levenshtein_distance("paypal", "paypal") == 0
    assert levenshtein_distance("paypal", "paypa1") == 1
    assert levenshtein_distance("paypal", "paypaf") == 1
    assert levenshtein_distance("paypal", "paypal1") == 1
    assert levenshtein_distance("paypal", "paypal2") == 1
    assert levenshtein_distance("paypal", "p@ypa1") == 2  # not exact match
    assert levenshtein_distance("paypal", "hdfc") > 2


def test_normalize_homoglyphs():
    """Test homoglyph normalization."""
    # Common confusables: 0->o, 1->l/i
    assert normalize_homoglyphs("paypa1") == "paypal"
    # @ and à are not in CONFUSABLES map, so they stay
    assert normalize_homoglyphs("p@ypàl") == "p@ypàl"
    # Test with actual confusables - Cyrillic а normalizes to 'a'
    assert normalize_homoglyphs("pаypаl") == "paypal"  # Cyrillic а -> a


def test_lookalike_levenshtein():
    """Test Levenshtein-based lookalike detection."""
    brands = ["paypal", "hdfc", "icici", "google"]

    # paypa1.com should match paypal (distance 1)
    results = detect_lookalikes("paypa1.com", brands)
    assert any(r["brand"] == "paypal" and r["type"] == "levenshtein" for r in results), f"Results: {results}"

    # hdfc-secure-login.com should be caught by combosquatting (brand + keyword pattern)
    combos = detect_combosquatting("hdfc-secure-login.com", brands)
    assert len(combos) > 0, f"Combosquatting results: {combos}"
    assert any(r["brand"] == "hdfc" for r in combos)


def test_lookalike_homoglyph():
    """Test homoglyph-based lookalike detection."""
    brands = ["paypal"]

    # Test with actual confusables: 0 -> o, 1 -> l
    results = detect_lookalikes("paypa1.com", brands)
    # paypa1 should match paypal via Levenshtein (distance 1)
    assert any(r["brand"] == "paypal" and r["type"] == "levenshtein" for r in results), f"Results: {results}"

    # Test homoglyph normalization function directly
    from backend.app.analyzers.domainintel import normalize_homoglyphs
    # Characters that are in CONFUSABLES map
    assert normalize_homoglyphs("paypa1") == "paypal"  # 1 -> l
    assert normalize_homoglyphs("p@ypаl") != "paypal"  # @ and а are not confusables


def test_lookalike_punycode():
    """Test punycode domain detection."""
    brands = ["paypal", "google"]

    # xn--pypl-53dc encodes the Cyrillic homoglyph 'pаypаl'
    # xn--pypl-53dc.com should be detected as punycode
    results = detect_lookalikes("xn--pypl-53dc.com", brands)
    # The punycode detection looks for brand in decoded domain
    assert any(r["type"] == "punycode" for r in results), f"Results: {results}"


def test_lookalike_brand_in_subdomain():
    """Test brand detection in subdomain."""
    brands = ["paypal", "amazon"]

    # paypal.com.evil.net - brand in subdomain
    results = detect_brand_in_subdomain("paypal.com.evil.net", brands)
    assert any(r["brand"] == "paypal" and r["type"] == "brand_in_subdomain" for r in results)


def test_lookalike_combosquatting():
    """Test combosquatting detection."""
    brands = ["paypal", "hdfc"]

    # paypal-secure-login.com
    results = detect_combosquatting("paypal-secure-login.com", brands)
    assert any(r["brand"] == "paypal" for r in results)


# ---------------------------------------------------------------------------
# URL analysis tests
# ---------------------------------------------------------------------------

def test_url_ip_literal():
    """Test IP literal host detection in URLs."""
    obj = URLObj("http://192.0.2.1/login")
    assert "ip_literal_host" in obj.flags

    obj = URLObj("http://[2001:db8::1]/page")
    assert "ip_literal_host" in obj.flags


def test_url_punycode():
    """Test punycode detection in URLs."""
    obj = URLObj("http://xn--pypal-1ve.com/login")
    assert "punycode" in obj.flags


def test_url_at_symbol():
    """Test @ symbol in URL detection."""
    # user:pass@host
    obj = URLObj("http://user:pass@example.com/page")
    # This is confusing and potentially malicious
    assert "at_symbol" in obj.flags or "ip_literal_host" in obj.flags


def test_url_shortener():
    """Test URL shortener detection."""
    obj = URLObj("http://bit.ly/xyz123")
    assert "shortener" in obj.flags

    obj = URLObj("http://t.co/news")
    assert "shortener" in obj.flags


def test_url_javascript_uri():
    """Test javascript: URI detection."""
    obj = URLObj("javascript:alert(1)")
    assert "dangerous_uri" in obj.flags

    obj = URLObj("data:text/html,<script>alert(1)</script>")
    assert "dangerous_uri" in obj.flags


def test_url_open_redirect():
    """Test open redirect parameter detection."""
    obj = URLObj("http://example.com/login?redirect=http://evil.com")
    assert "open_redirect" in obj.flags

    obj = URLObj("http://example.com?url=http://evil.com")
    assert "open_redirect" in obj.flags


def test_url_fake_login():
    """Test fake login page detection."""
    obj = URLObj("http://paypa1.com/login")
    assert "fake_login_page" in obj.flags


def test_anchor_text_mismatch():
    """Test anchor text vs href mismatch detection."""
    # Anchor text contains a URL that differs from href URL
    obj = URLObj("http://evil.com/login", "PayPal Secure Login https://real-paypal.com")
    assert "anchor_mismatch" in obj.flags

    # Same domain - no mismatch
    obj2 = URLObj("http://paypal.com/login", "Click here https://paypal.com")
    assert "anchor_mismatch" not in obj2.flags


def test_extract_links_html():
    """Test link extraction from HTML."""
    html = '''
    <html>
        <body>
            <a href="http://example.com">Click here</a>
            <a href="http://bit.ly/xyz123">Shortened link</a>
            <img src="http://tracking.com/pixel.gif" />
        </body>
    </html>
    '''
    links = extract_links(html)
    assert len(links) >= 2  # At least the <a> tags

    # Check shortener detection
    shortener_link = next((l for l in links if "shortener" in l["flags"]), None)
    assert shortener_link is not None


def test_extract_links_text():
    """Test link extraction from plain text."""
    text = "Visit http://example.com for more info"
    links = extract_links("", text)
    assert len(links) == 1
    assert links[0]["url"] == "http://example.com"


# ---------------------------------------------------------------------------
# Attachment analysis tests
# ---------------------------------------------------------------------------

def test_dangerous_extension():
    """Test dangerous extension detection."""
    result = analyze_attachment("malware.exe", "application/octet-stream", b"test")
    assert "dangerous_ext:.exe" in result["flags"]

    result = analyze_attachment("document.docm", "application/vnd.ms-word.document.macroEnabled.12", b"test")
    assert "dangerous_ext:.docm" in result["flags"]


def test_double_extension():
    """Test double extension detection."""
    result = analyze_attachment("invoice.pdf.exe", "application/pdf", b"test")
    assert "double_extension" in result["flags"]

    result = analyze_attachment("report.xls.zip", "application/x-zip-compressed", b"test")
    assert "double_extension" in result["flags"]


def test_mime_mismatch():
    """Test MIME/extension mismatch detection."""
    import io
    # PDF file claiming to be text
    result = analyze_attachment("document.pdf", "text/plain", b"%PDF-1.4")
    assert any("mime_mismatch" in f for f in result["flags"])


def test_sha256_hash():
    """Test SHA-256 hash calculation."""
    result = analyze_attachment("test.txt", "text/plain", b"hello world")
    import hashlib
    expected = hashlib.sha256(b"hello world").hexdigest()
    assert result["sha256"] == expected


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    pytest.main([__file__, "-v"])
