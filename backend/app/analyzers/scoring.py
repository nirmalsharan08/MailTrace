"""Scoring and verdict calculation per CLAUDE.md section 6.8."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from ..config import get_settings
from ..schemas import Severity, Signal
from ..utils.ip import is_private_ip

# Severity multipliers for noisy-OR combination
SEVERITY_MULTIPLIER = {
    Severity.info: 0.0,
    Severity.low: 0.25,
    Severity.med: 0.6,
    Severity.high: 1.0,
}


class OriginAssessment(str, Enum):
    """Origin assessment result types."""
    COMPROMISED_ACCOUNT = "compromised_account"
    SPOOFED_DOMAIN = "spoofed_domain"
    ANONYMIZED_INFRASTRUCTURE = "anonymized_infrastructure"
    DIRECT_ACTOR_INFRASTRUCTURE = "direct_actor_infrastructure"
    UNKNOWN = "unknown"


@dataclass
class VerdictResult:
    """Final verdict with confidence and reasons."""
    verdict: str = "legitimate"
    score: float = 0.0  # 0-100
    confidence: float = 0.0  # 0-1
    origin_assessment: str = "unknown"
    origin_confidence: float = 0.0
    reasons: list[str] = field(default_factory=list)
    signals: list[Any] = field(default_factory=list)  # For compatibility

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "score": self.score,
            "confidence": self.confidence,
            "origin_assessment": self.origin_assessment,
            "origin_confidence": self.origin_confidence,
            "reasons": self.reasons,
        }


def calculate_risk_score(signals: list[Signal], ml_phish_prob: float = 0.0) -> float:
    """
    Calculate risk score using noisy-OR formula.

    risk = 1 - Π(1 - w_i * s_i)
    where w_i is signal weight and s_i is severity multiplier.

    Positive signals increase risk. Signals with signal_reduction > 0
    decrease the overall risk.

    Then blend with ML probability:
    final = 0.6 * rules_risk + 0.4 * ml_phish_prob
    """
    if not signals and ml_phish_prob == 0.0:
        return 0.0

    # Separate positive signals from negative (reduction) signals
    positive_signals = [
        s for s in signals
        if not hasattr(s, "signal_reduction") or s.signal_reduction is None or s.signal_reduction <= 0
    ]
    reduction_signals = [
        s for s in signals
        if hasattr(s, "signal_reduction") and s.signal_reduction is not None and s.signal_reduction > 0
    ]

    # Noisy-OR combination for positive signals
    product = 1.0
    for sig in positive_signals:
        severity_mult = SEVERITY_MULTIPLIER.get(sig.severity, 0.0)
        contribution = sig.weight * severity_mult
        # Clamp contribution to [0, 1]
        contribution = max(0.0, min(1.0, contribution))
        product *= (1.0 - contribution)

    rules_risk = 1.0 - product

    # Apply reduction signals (subtract from risk)
    total_reduction = 0.0
    for sig in reduction_signals:
        reduction = sig.weight * sig.signal_reduction  # signal_reduction is a fraction of weight
        total_reduction = min(0.5, total_reduction + reduction)  # Cap total reduction at 50%

    rules_risk = max(0.0, rules_risk - total_reduction)

    # Get weights from settings
    settings = get_settings()
    rule_weight = settings.rule_weight
    ml_weight = settings.ml_weight

    # Blend with ML probability
    final_risk = (rule_weight * rules_risk) + (ml_weight * ml_phish_prob)

    # Scale to 0-100
    return min(100.0, final_risk * 100)


def determine_verdict(score: float) -> str:
    """
    Determine verdict label based on score.

    Bands:
    - 0-24: legitimate
    - 25-49: suspicious
    - 50-74: likely phishing/fraud
    - 75-100: high-risk
    """
    if score <= 24:
        return "legitimate"
    elif score <= 49:
        return "suspicious"
    elif score <= 74:
        return "likely phishing"
    else:
        return "high-risk"


def get_sub_label(signals: list[Signal], score: float) -> str:
    """
    Determine sub-label based on signal types.

    Sub-labels: spoofed, impersonation, phishing, bec, malware-delivery, compromised-account
    Only returns a sub-label for non-legitimate verdicts.
    """
    # Don't add sub-label for legitimate verdicts
    if score <= 24:
        return ""

    signal_names = {s.name for s in signals}

    # Check for compromised account (SPF/DKIM pass or explicit reply_to_mismatch without auth fail)
    auth_failed = "spf_fail" in signal_names or "dkim_fail" in signal_names
    if not auth_failed and (
        "reply_to_mismatch" in signal_names or "auth_reply_to_mismatch" in signal_names
    ):
        return "compromised-account"

    # Check for malware delivery first (dangerous attachments take precedence over invoice lure)
    if signal_names & {"malicious_attachment", "dangerous_extension", "dangerous_attachment"}:
        return "malware-delivery"

    # Check for executive/brand impersonation or BEC
    if signal_names & {"payment_diversion", "gift_card_request", "confidentiality_request"}:
        return "bec"

    # Check for authentication failures
    if auth_failed:
        return "spoofed"

    # Check for impersonation
    if signal_names & {
        "exec_impersonation",
        "exec_impersonation_free_mail",
        "exec_impersonation_reply_to_mismatch",
        "display_name_brand_mismatch",
        "freemail_corporate_impersonation",
    }:
        return "impersonation"

    # Check for phishing indicators
    phish_signals = {"lookalike_domain", "url_fake_login", "credential_harvesting", "ml_phishing_probability"}
    if signal_names & phish_signals:
        return "phishing"

    if signal_names & {"urgency_language", "fake_invoice"}:
        return "bec"

    return "phishing"


def calculate_confidence(
    signals: list[Signal],
    origin_trust: float,
    auth_pass: bool,
    errors: list[str],
) -> float:
    """
    Calculate confidence score (0-1).

    Higher when many independent signals agree and verification succeeded.
    Lower when headers are missing or offline lookups failed.
    """
    # Start with base confidence based on origin trust
    confidence = origin_trust

    # Boost for consistent high-severity signals
    high_count = sum(1 for s in signals if s.severity == Severity.high)
    if high_count >= 2:
        confidence = min(1.0, confidence + 0.1)
    elif high_count == 0 and signals:
        confidence *= 0.8

    # Adjust for authentication status
    if auth_pass:
        confidence = min(1.0, confidence * 1.1)

    # Penalize for errors
    if errors:
        confidence *= (0.7 ** len(errors))

    return max(0.0, min(1.0, confidence))


def determine_origin_assessment(
    auth_result: Any,
    origin_hops: list[dict],
    trusted_relays: list[str],
    risk_score: float = 0.0,
    reply_to_domain: str = "",
    from_domain: str = "",
) -> tuple[str, float]:
    """
    Determine origin assessment and confidence.

    Returns (origin_assessment, confidence).

    Logic:
    - compromised_account: only when auth passes (SPF/DKIM pass) AND risk_score >= 50
    - spoofed_domain: auth fails (SPF/DKIM fail) and DMARC fail/quarantine
    - anonymized_infrastructure: Tor/VPN/proxy at origin
    - direct_actor_infrastructure: trusted internal relay, cloud with auth pass, or private IP
    - unknown: ambiguous cases
    """
    if not origin_hops:
        return OriginAssessment.UNKNOWN.value, 0.3

    # Check SPF/DKIM pass
    spf_pass = getattr(auth_result, 'spf', 'none') == 'pass' if auth_result else False
    dkim_pass = getattr(auth_result, 'dkim', 'none') == 'pass' if auth_result else False
    dmarc_result = getattr(auth_result, 'dmarc', 'none') if auth_result else 'none'
    auth_pass = spf_pass or dkim_pass

    # Get first public hop (handle both 'ip' and 'from_ip' keys)
    public_hops = []
    for h in origin_hops:
        ip = h.get('from_ip') or h.get('ip', '')
        if ip and not is_private_ip(ip):
            public_hops.append(h)

    if not public_hops:
        return OriginAssessment.UNKNOWN.value, 0.5

    first_hop = public_hops[0]

    # Check if first hop is from a trusted relay
    first_by_host = first_hop.get('by_host', '').lower()
    first_from_host = first_hop.get('from_host', '').lower()

    # Check for anonymized infrastructure (Tor, VPN, proxy) - highest priority
    if first_hop.get('is_tor_exit', False) or first_hop.get('is_vpn_proxy', False):
        return OriginAssessment.ANONYMIZED_INFRASTRUCTURE.value, 0.8

    # Check if the hop appears to be from a trusted internal relay
    # Internal emails often go through internal relays that may not be in trusted_relays_list
    is_internal_relay = first_by_host in trusted_relays or any(
        trust in first_by_host for trust in trusted_relays
    )
    is_internal_sending = first_from_host in trusted_relays or any(
        trust in first_from_host for trust in trusted_relays
    )

    # For internal emails with SPF/DKIM pass, this is a normal internal send
    if auth_pass and (is_internal_relay or is_internal_sending):
        return OriginAssessment.DIRECT_ACTOR_INFRASTRUCTURE.value, 0.9

    # Cloud hosting but with authentication pass - could be legitimate
    # (e.g., internal mail server in the cloud)
    if first_hop.get('is_cloud', False) and auth_pass:
        return OriginAssessment.DIRECT_ACTOR_INFRASTRUCTURE.value, 0.7

    # For internal domains without auth, or with passing auth
    # Check if the from_host matches a corporate domain pattern
    if first_hop.get('is_private', False) and not is_internal_relay:
        # Private IP from unknown relay - could be internal
        return OriginAssessment.DIRECT_ACTOR_INFRASTRUCTURE.value, 0.6

    # Compromised account: ONLY when auth passes AND risk_score >= 50
    # Reply-To on related domain is NOT a signal for compromised account
    if auth_pass and risk_score >= 50:
        return OriginAssessment.COMPROMISED_ACCOUNT.value, min(0.85, 0.7 + (risk_score / 1000))

    # SPF fail and/or DMARC fail/quarantine suggests spoofed domain
    if not spf_pass and not dkim_pass:
        if dmarc_result in ('fail', 'quarantine'):
            return OriginAssessment.SPOOFED_DOMAIN.value, 0.8

    # Default to unknown for ambiguous cases
    return OriginAssessment.UNKNOWN.value, 0.5


def _deduplicate_signals(signals: list[Signal]) -> list[Signal]:
    """Deduplicate signals by (name, evidence) key, keeping highest weight."""
    seen: dict[tuple, Signal] = {}
    for sig in signals:
        key = (sig.name, sig.evidence)
        if key not in seen or sig.weight > seen[key].weight:
            seen[key] = sig
    return list(seen.values())


def compute_verdict(
    signals: list[Signal],
    ml_phish_prob: float,
    auth_result: Any,
    origin_hops: list[dict],
    errors: list[str],
    reply_to_domain: str = "",
    from_domain: str = "",
) -> VerdictResult:
    """
    Compute final verdict from all analyzer results.
    """
    # Deduplicate signals by (name, evidence) - fix for duplicate lookalike signals
    signals = _deduplicate_signals(signals)

    # Calculate risk score
    score = calculate_risk_score(signals, ml_phish_prob)

    # Calculate confidence
    origin_assessment, origin_conf = determine_origin_assessment(
        auth_result, origin_hops, get_settings().trusted_relays_list,
        risk_score=score, reply_to_domain=reply_to_domain, from_domain=from_domain
    )
    spf_pass = getattr(auth_result, 'spf', 'none') == 'pass'
    dkim_pass = getattr(auth_result, 'dkim', 'none') == 'pass'
    auth_pass = spf_pass or dkim_pass
    confidence = calculate_confidence(signals, origin_conf, auth_pass, errors)

    # Determine verdict label
    verdict = determine_verdict(score)

    # Get sub-label (only for non-legitimate verdicts)
    sub_label = get_sub_label(signals, score)
    if sub_label:
        verdict = f"{verdict} ({sub_label})"

    # Get top 5 reasons from positive signals (exclude reduction/benign signals)
    reasons = []
    positive_for_reasons = [
        s for s in signals
        if not getattr(s, "signal_reduction", None) and s.severity != Severity.info
    ]
    sorted_signals = sorted(
        positive_for_reasons or signals,
        key=lambda s: SEVERITY_MULTIPLIER.get(s.severity, 0) * s.weight,
        reverse=True,
    )[:5]
    for sig in sorted_signals:
        sev_label = sig.severity.value if isinstance(sig.severity, Severity) else str(sig.severity)
        reasons.append(f"{sig.evidence} [{sev_label}]")

    return VerdictResult(
        verdict=verdict,
        score=score,
        confidence=confidence,
        origin_assessment=origin_assessment,  # Already a string
        origin_confidence=origin_conf,
        reasons=reasons,
        signals=signals,  # Store signals for transparency
    )
