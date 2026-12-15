"""Domain Intelligence analyzer: WHOIS, DNS, lookalike detection per CLAUDE.md 6.5."""
from __future__ import annotations

import unicodedata
from functools import lru_cache
from pathlib import Path
from typing import Any

import dns.exception
import dns.resolver
import tldextract
import whois

from ..config import get_settings, load_brands, load_json
from ..schemas import AnalyzerResult, Severity

# Fixtures path for offline mode
FIXTURES_PATH = Path(__file__).resolve().parent.parent.parent.parent / "samples" / "fixtures.json"


# ---------------------------------------------------------------------------
# Fixtures loader
# ---------------------------------------------------------------------------

@lru_cache(maxsize=1)
def load_domain_fixtures() -> dict[str, Any]:
    """Load domain fixtures for offline mode testing."""
    return load_json(FIXTURES_PATH).get("domains", {}) if load_json(FIXTURES_PATH) else {}


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def _get_settings():
    """Get current settings (allows dynamic changes)."""
    return get_settings()


def _is_offline_mode() -> bool:
    return _get_settings().offline_mode


@lru_cache(maxsize=256)
def dns_txt_cached(domain: str) -> list[str]:
    """Fetch TXT records with caching."""
    import dns.resolver
    if _is_offline_mode():
        return []
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        resolver.lifetime = 3
        answers = resolver.resolve(domain, "TXT")
        return [r.data.to_text().strip('"') for r in answers]
    except Exception:
        return []


@lru_cache(maxsize=256)
def dns_a_cached(domain: str) -> list[str]:
    """Fetch A records with caching."""
    if _is_offline_mode():
        return []
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        resolver.lifetime = 3
        answers = resolver.resolve(domain, "A")
        return [r.data.address for r in answers]
    except Exception:
        return []


@lru_cache(maxsize=256)
def dns_mx_cached(domain: str) -> list[str]:
    """Fetch MX records with caching."""
    if _is_offline_mode():
        return []
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        resolver.lifetime = 3
        answers = resolver.resolve(domain, "MX")
        # Return exchange hostnames, not preference values
        return [r.exchange.to_text().rstrip('.').lower() for r in answers]
    except Exception:
        return []


@lru_cache(maxsize=256)
def dns_ns_cached(domain: str) -> list[str]:
    """Fetch NS records with caching."""
    if _is_offline_mode():
        return []
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        resolver.lifetime = 3
        answers = resolver.resolve(domain, "NS")
        return [r.to_text().rstrip('.').lower() for r in answers]
    except Exception:
        return []


@lru_cache(maxsize=512)
def whois_lookup(domain: str) -> dict[str, Any]:
    """WHOIS lookup for domain age, registrar, etc."""
    if _is_offline_mode():
        return {"error": "offline_mode"}
    try:
        w = whois.whois(domain)
        return {
            "creation_date": w.creation_date,
            "registrar": w.registrar,
            "registrant_country": getattr(w, "country", None),
            "name_servers": w.name_servers,
        }
    except Exception as e:
        return {"error": str(e)}


# ---------------------------------------------------------------------------
# Lookalike detection
# ---------------------------------------------------------------------------

CONFUSABLES = {
    '0': 'o', '1': 'l', '2': None, '3': None, '4': None, '5': None, '6': None,
    '7': None, '8': 'b', '9': None, 'a': 'a', 'e': 'e', 'g': 'g', 'i': 'i',
    'l': 'l', 'o': 'o', 's': 's', 'b': 'b',
}

# Unicode confusables map for common homoglyphs (Cyrillic, Greek, etc.)
# Maps Unicode codepoints that look like Latin letters to their Latin equivalents
UNICODE_CONFUSABLES = {
    # Cyrillic
    'а': 'a',  # а (Cyrillic small A)
    'е': 'e',  # е (Cyrillic small E)
    'о': 'o',  # о (Cyrillic small O)
    'р': 'p',  # р (Cyrillic small ER)
    'с': 'c',  # с (Cyrillic small ES)
    'х': 'x',  # х (Cyrillic small HA)
    'ю': 'y',  # ю (Cyrillic small YU) - not a direct homoglyph
    # Greek
    'α': 'a',  # α (Greek small Alpha)
    'ε': 'e',  # ε (Greek small Epsilon)
    'ο': 'o',  # ο (Greek small Omicron)
    'π': 'p',  # π (Greek small Pi)
    'ρ': 'r',  # ρ (Greek small Rho)
    'σ': 'c',  # σ (Greek small Sigma)
    'τ': 't',  # τ (Greek small Tau)
    'υ': 'y',  # υ (Greek small Upsilon)
}


def normalize_homoglyphs(text: str) -> str:
    """Normalize homoglyph characters to ASCII equivalents.

    Handles both ASCII confusables (via CONFUSABLES map) and Unicode homoglyphs
    (Cyrillic, Greek, etc.) that visually resemble Latin letters.
    """
    result = []
    for char in text.lower():
        # First check Unicode confusables (Cyrillic, Greek, etc.)
        if char in UNICODE_CONFUSABLES:
            result.append(UNICODE_CONFUSABLES[char])
            continue
        # Then check standard ASCII confusables
        normalized = unicodedata.normalize('NFKD', char)
        if normalized in CONFUSABLES and CONFUSABLES[normalized]:
            result.append(CONFUSABLES[normalized])
        else:
            result.append(char)
    return ''.join(result)


def levenshtein_distance(s1: str, s2: str) -> int:
    """Calculate Levenshtein distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def detect_lookalikes(domain: str, brands: list[str] | None = None) -> list[dict[str, Any]]:
    """Detect lookalike domains for known brands."""
    if brands is None:
        brands = load_brands()

    results = []
    domain = domain.lower()

    # Extract the domain part (without www, etc.)
    ext = tldextract.extract(domain)
    domain_label = ext.domain or ""

    for brand in set(brands):
        brand_lower = brand.lower().strip()
        if not brand_lower:
            continue

        # Levenshtein distance <= 2 on domain label (exclude exact match dist == 0)
        if domain_label and len(brand_lower) >= 3:
            dist = levenshtein_distance(domain_label, brand_lower)
            max_dist = 1 if len(brand_lower) == 3 else 2
            if 0 < dist <= max_dist:
                results.append({
                    "type": "levenshtein",
                    "brand": brand,
                    "domain": domain_label,
                    "distance": dist,
                })

        # Homoglyph detection
        normalized_domain = normalize_homoglyphs(domain_label)
        if domain_label != normalized_domain and brand_lower == normalized_domain:
            results.append({
                "type": "homoglyph",
                "brand": brand,
                "domain": domain_label,
                "normalized": normalized_domain,
            })

        # Punycode domain detection (in any label)
        if any(label.startswith("xn--") for label in domain.split(".")):
            try:
                import idna
                # Decode punycode to Unicode
                labels = domain.split('.')
                decoded_labels = []
                for label in labels:
                    if label.startswith('xn--'):
                        try:
                            decoded_label = idna.decode(label)
                            decoded_labels.append(decoded_label)
                        except Exception:
                            decoded_labels.append(label)
                    else:
                        decoded_labels.append(label)
                decoded = '.'.join(decoded_labels)
                # Check both the raw decoded and normalized versions
                # (normalized handles Unicode confusables like Cyrillic)
                decoded_norm = normalize_homoglyphs(decoded).lower()
                if brand_lower in decoded.lower() or brand_lower in decoded_norm:
                    results.append({
                        "type": "punycode",
                        "brand": brand,
                        "domain": domain,
                        "decoded": decoded,
                        "decoded_normalized": decoded_norm
                        if decoded != normalize_homoglyphs(decoded) else None,
                    })
            except Exception:
                pass

    return results


def detect_brand_in_subdomain(domain: str, brands: list[str] | None = None) -> list[dict[str, Any]]:
    """Detect brand name embedded in subdomain."""
    if brands is None:
        brands = load_brands()

    results = []
    domain = domain.lower()

    ext = tldextract.extract(domain)
    subdomain = ext.subdomain

    if subdomain:
        for brand in brands:
            if brand.lower() in subdomain:
                results.append({
                    "type": "brand_in_subdomain",
                    "brand": brand,
                    "subdomain": subdomain,
                    "domain": ext.domain + "." + ext.suffix,
                })

    return results


def detect_combosquatting(domain: str, brands: list[str] | None = None) -> list[dict[str, Any]]:
    """Detect combosquatting patterns like brand-secure-login.com."""
    if brands is None:
        brands = load_brands()

    results = []
    domain = domain.lower()

    ext = tldextract.extract(domain)
    domain_label = ext.domain or ""

    # Common login-related keywords
    keywords = ['login', 'signin', 'sign-in', 'verify', 'secure', 'account', 'update', 'secure-login']

    for brand in brands:
        brand_lower = brand.lower()
        for kw in keywords:
            pattern = f"{brand_lower}-{kw}"
            if pattern in domain_label or domain_label.startswith(f"{brand_lower}{kw}"):
                results.append({
                    "type": "combosquatting",
                    "brand": brand,
                    "domain": domain_label,
                    "pattern": pattern,
                })

    return results


def analyze_domain(domain: str) -> dict[str, Any]:
    """Full domain intelligence analysis."""
    result = {
        "domain": domain,
        "whois": {},
        "dns": {},
        "lookalikes": [],
        "age_days": None,
    }

    # In offline mode, use fixtures
    if _is_offline_mode():
        fixtures = load_domain_fixtures()
        domain_data = fixtures.get(domain, {})
        if domain_data:
            result["whois"] = domain_data
            result["age_days"] = domain_data.get("age_days")
            result["dns"] = {"a": [], "mx": [], "ns": [], "txt": []}
            # Lookalike detection still works with brand list
            brands = load_brands()
            result["lookalikes"] = detect_lookalikes(domain, brands)
            result["lookalikes"].extend(detect_brand_in_subdomain(domain, brands))
            result["lookalikes"].extend(detect_combosquatting(domain, brands))
            return result

    # WHOIS
    whois_data = whois_lookup(domain)
    result["whois"] = whois_data

    # Domain age from WHOIS
    if whois_data.get("creation_date"):
        try:
            from datetime import datetime, timezone
            creation = whois_data["creation_date"]
            if isinstance(creation, list):
                creation = creation[0]
            if isinstance(creation, str):
                # Try parsing various date formats
                for fmt in ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%d", "%d-%m-%Y", "%m/%d/%Y"]:
                    try:
                        creation_dt = datetime.strptime(creation, fmt)
                        break
                    except ValueError:
                        continue
                else:
                    creation_dt = None
            elif hasattr(creation, 'datetime'):
                creation_dt = creation.datetime
            else:
                creation_dt = None

            if creation_dt:
                age_delta = datetime.now(timezone.utc) - creation_dt.replace(
                    tzinfo=timezone.utc
                )
                result["age_days"] = age_delta.days
        except Exception:
            pass

    # DNS records
    result["dns"] = {
        "a": dns_a_cached(domain),
        "mx": dns_mx_cached(domain),
        "ns": dns_ns_cached(domain),
        "txt": dns_txt_cached(domain),
    }

    # Lookalike detection
    brands = load_brands()
    result["lookalikes"] = detect_lookalikes(domain, brands)
    result["lookalikes"].extend(detect_brand_in_subdomain(domain, brands))
    result["lookalikes"].extend(detect_combosquatting(domain, brands))

    return result


class DomainIntelResult(AnalyzerResult):
    """Result of domain intelligence analysis."""
    domain: str = ""
    age_days: int | None = None
    registrar: str = ""
    mx_records: list[str] = []
    lookalikes: list[dict[str, Any]] = []
    flags: list[str] = []


def analyze_domain_intel(email: Any) -> DomainIntelResult:
    """Analyze domains from an email (sender, return-path, reply-to, links)."""
    res = DomainIntelResult()
    domains_to_check: list[str] = []
    seen_domains: set[str] = set()

    def _add_domain(raw_domain: str) -> None:
        d = raw_domain.strip().lower().split(":")[0]
        if d and "." in d and d not in seen_domains:
            seen_domains.add(d)
            domains_to_check.append(d)

    if hasattr(email, "from_addr") and email.from_addr and "@" in email.from_addr:
        _add_domain(email.from_addr.split("@")[-1])
    if hasattr(email, "return_path") and email.return_path and "@" in email.return_path:
        _add_domain(email.return_path.split("@")[-1])
    if hasattr(email, "reply_to") and email.reply_to and "@" in email.reply_to:
        _add_domain(email.reply_to.split("@")[-1])

    if hasattr(email, "links") and email.links:
        from urllib.parse import urlparse

        for link in email.links:
            url = link.get("url", "") if isinstance(link, dict) else ""
            if url:
                try:
                    parsed = urlparse(url)
                    if parsed.hostname:
                        _add_domain(parsed.hostname)
                except Exception:
                    pass

    all_lookalikes: list[dict[str, Any]] = []
    mx_records: list[str] = []
    domain_summaries: list[dict[str, Any]] = []
    is_offline = _is_offline_mode()

    for domain in domains_to_check:
        info = analyze_domain(domain)
        age_days = info.get("age_days")
        whois_info = info.get("whois", {}) or {}
        registrar = str(whois_info.get("registrar") or "")
        mx_data = info.get("dns", {}).get("mx", []) or []
        lookalikes = info.get("lookalikes", []) or []

        if age_days is not None:
            if age_days < 30:
                res.add_signal(
                    name="domain_age_high",
                    severity=Severity.high,
                    weight=1.0,
                    evidence=f"Domain {domain} is only {age_days} days old",
                    category="domain",
                )
            elif age_days < 90:
                res.add_signal(
                    name="domain_age_medium",
                    severity=Severity.med,
                    weight=0.6,
                    evidence=f"Domain {domain} is only {age_days} days old",
                    category="domain",
                )

        if registrar and not res.registrar:
            res.registrar = registrar

        if mx_data == [] and not is_offline:
            res.add_signal(
                name="no_mx_record",
                severity=Severity.med,
                weight=0.6,
                evidence=f"Domain {domain} has no MX record but is sending mail",
                category="domain",
            )

        mx_records.extend(mx_data)
        all_lookalikes.extend(lookalikes)

        domain_summaries.append({
            "domain": domain,
            "age_days": age_days,
            "registrar": registrar or None,
            "creation_date": str(whois_info.get("creation_date") or "") or None,
            "mx_records": mx_data,
            "is_lookalike": bool(lookalikes),
            "lookalike_match": lookalikes[0].get("brand") if lookalikes else None,
        })

    res.domain = ", ".join(domains_to_check)[:100]
    res.lookalikes = all_lookalikes
    res.mx_records = list(dict.fromkeys(mx_records))[:10]
    res.details = {"domains": domain_summaries}

    seen_lookalike_keys: set[tuple[str, str, str]] = set()
    for lk in all_lookalikes:
        brand = lk.get("brand", "unknown")
        lk_type = str(lk.get("type") or "")
        lk_domain = str(lk.get("domain") or "")
        key = (brand, lk_type, lk_domain)
        if key in seen_lookalike_keys:
            continue
        seen_lookalike_keys.add(key)
        res.add_signal(
            name="lookalike_domain",
            severity=Severity.high,
            weight=1.0,
            evidence=f"Domain looks like brand '{brand}' via {lk_type}: {lk_domain}",
            category="domain",
        )
        res.flags.append(f"lookalike:{lk_type}")

    return res
