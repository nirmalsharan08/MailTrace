"""Content ML analyzer: TF-IDF classifier + BEC rules per CLAUDE.md 6.7."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import get_settings, load_execs
from ..schemas import AnalyzerResult, Severity, Signal

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def _get_settings():
    return get_settings()


def _is_offline_mode() -> bool:
    return _get_settings().offline_mode


MODEL_PATH = (
    Path(__file__).resolve().parent.parent.parent.parent / "ml" / "models" / "content.joblib"
)


# ---------------------------------------------------------------------------
# BEC / Social Engineering Detection
# ---------------------------------------------------------------------------

# Urgency patterns (weight-based, not all triggers high severity)
# In legitimate newsletters, "today" is common and not urgent
URGENCY_KEYWORDS = {
    "urgent", "urgent!", "asap", "immediately", "right away",
    "within 24 hours", "24 hours", "deadline", "expire", "limited time",
}

# Payment diversion patterns
PAYMENT_REDIRECTION_KEYWORDS = {
    "change.*bank.*account", "new.*account.*number", "updated.*iban",
    "new.*iban", "bank.*details.*changed", "swift.*updated",
}

# Gift card / wire transfer patterns
GIFT_CARD_PATTERNS = {
    "gift.*card", "wire.*transfer", "transfer.*funds",
    "send.*money", "western.*union", "moneygram",
}

# Credential harvesting patterns
CREDENTIAL_PATTERNS = {
    "verify.*password", "confirm.*login", "unusual.*sign.?in",
    "account.*access", "security.*alert", "click.*to.*verify",
    "reset.*your.*password", "confirm.*account",
}

# Invoice / purchase order patterns
INVOICE_PATTERNS = {
    "invoice", "purchase.*order", "po#", "po \\d+", "billing",
    "payment.*overdue", "outstanding.*invoice",
}


@dataclass
class ContentAnalysisResult:
    """Result of content analysis."""
    label: str = "legitimate"
    probabilities: dict[str, float] = field(default_factory=dict)
    bec_patterns: list[dict[str, Any]] = field(default_factory=list)
    top_terms: list[str] = field(default_factory=list)


def detect_urgency_signals(text: str) -> list[Signal]:
    """Detect urgency-based social engineering signals."""
    signals = []
    text_lower = text.lower()
    for pattern in URGENCY_KEYWORDS:
        if re.search(pattern, text_lower, re.IGNORECASE):
            signals.append(Signal(
                name="urgency_language",
                severity=Severity.med,
                weight=0.5,
                evidence=f"Urgency language detected: '{pattern}'",
                category="bec",
            ))
    return signals


def detect_payment_diversion_signals(text: str) -> list[Signal]:
    """Detect payment diversion / bank detail change patterns."""
    signals = []
    text_lower = text.lower()
    for pattern in PAYMENT_REDIRECTION_KEYWORDS:
        if re.search(pattern, text_lower, re.IGNORECASE):
            signals.append(Signal(
                name="payment_diversion",
                severity=Severity.high,
                weight=0.8,
                evidence=f"Payment diversion language: '{pattern}'",
                category="bec",
            ))
    return signals


def detect_gift_card_signals(text: str) -> list[Signal]:
    """Detect gift card / wire transfer request patterns."""
    signals = []
    text_lower = text.lower()
    for pattern in GIFT_CARD_PATTERNS:
        if re.search(pattern, text_lower, re.IGNORECASE):
            signals.append(Signal(
                name="gift_card_request",
                severity=Severity.high,
                weight=0.9,
                evidence=f"Gift card/wire transfer language: '{pattern}'",
                category="bec",
            ))
    return signals


def detect_credential_harvesting_signals(text: str) -> list[Signal]:
    """Detect credential harvesting request patterns."""
    signals = []
    text_lower = text.lower()
    for pattern in CREDENTIAL_PATTERNS:
        if re.search(pattern, text_lower, re.IGNORECASE):
            signals.append(Signal(
                name="credential_harvesting",
                severity=Severity.high,
                weight=0.9,
                evidence=f"Credential harvesting language: '{pattern}'",
                category="bec",
            ))
    return signals


def detect_invoice_patterns_signals(text: str) -> list[Signal]:
    """Detect fake invoice / purchase order patterns."""
    signals = []
    text_lower = text.lower()
    for pattern in INVOICE_PATTERNS:
        if re.search(pattern, text_lower, re.IGNORECASE):
            signals.append(Signal(
                name="fake_invoice",
                severity=Severity.high,
                weight=0.8,
                evidence=f"Invoice/purchase order language: '{pattern}'",
                category="bec",
            ))
    return signals


def detect_exec_impersonation(
    display_name: str, from_addr: str, reply_to: str
) -> list[Signal]:
    """Detect executive impersonation: display name matches exec, address is external/free-mail."""
    signals = []
    execs = load_execs()

    if not execs:
        return signals

    # Check if display name contains an executive name
    display_lower = display_name.lower() if display_name else ""
    exec_found = None
    for exec_name in execs:
        # Match partial names (e.g., "joseph" matches "Joseph Miller")
        if exec_name.lower() in display_lower or display_lower in exec_name.lower():
            exec_found = exec_name
            break

    if exec_found:
        # Check if sender address is external or free-mail
        if from_addr:
            from_domain = from_addr.split("@")[-1] if "@" in from_addr else ""
            # Free email providers
            free_providers = {
                "gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
                "aol.com", "icloud.com", "protonmail.com", "mail.com",
            }

            if from_domain in free_providers:
                signals.append(
                    Signal(
                        name="exec_impersonation_free_mail",
                        severity=Severity.high,
                        weight=0.9,
                        evidence=(
                            f"Display name '{display_name}' matches exec "
                            f"'{exec_found}' but uses free email {from_domain}"
                        ),
                        category="bec",
                    )
                )
            elif reply_to:
                reply_domain = reply_to.split("@")[-1] if "@" in reply_to else ""
                if reply_domain != from_domain:
                    signals.append(
                        Signal(
                            name="exec_impersonation_reply_to_mismatch",
                            severity=Severity.high,
                            weight=0.85,
                            evidence=(
                                f"Executive impersonation: display name "
                                f"'{display_name}' with mismatched Reply-To"
                            ),
                            category="bec",
                        )
                    )

    return signals


def detect_confidentiality_requests(text: str) -> list[Signal]:
    """Detect 'keep this confidential' type requests."""
    signals = []
    text_lower = text.lower()
    patterns = [
        "keep.*this.*confidential",
        "do not share",
        "strictly confidential",
        "not for public",
    ]
    for pattern in patterns:
        if re.search(pattern, text_lower, re.IGNORECASE):
            signals.append(Signal(
                name="confidentiality_request",
                severity=Severity.med,
                weight=0.5,
                evidence=f"Confidentiality language: '{pattern}'",
                category="bec",
            ))
    return signals


class ContentMLResult(AnalyzerResult):
    """Result of content ML + BEC analysis."""
    signals: list[Signal] = field(default_factory=list)
    label: str = "legitimate"
    probabilities: dict[str, float] = field(default_factory=dict)
    bec_patterns: list[dict[str, Any]] = field(default_factory=list)
    top_terms: list[str] = field(default_factory=list)


def analyze_content(subject: str, body_text: str, body_html: str,
                   display_name: str = "", from_addr: str = "",
                   reply_to: str = "") -> ContentMLResult:
    """Run content ML classification and BEC rule detection.

    Uses TF-IDF + Logistic Regression if model exists, otherwise uses rules only.
    """
    res = ContentMLResult()

    # Combine subject and body for analysis
    combined_text = f"{subject}\n{body_text}\n{body_html[:5000] if body_html else ''}"

    # Try to use ML model
    ml_result = None
    try:
        import joblib

        if MODEL_PATH.exists():
            model_data = joblib.load(MODEL_PATH)
            vectorizer = model_data.get("vectorizer")
            classifier = model_data.get("classifier")

            if vectorizer and classifier:
                X = vectorizer.transform([combined_text])
                probs = classifier.predict_proba(X)[0]
                classes = classifier.classes_

                res.label = classes[probs.argmax()]
                res.probabilities = {cls: float(p) for cls, p in zip(classes, probs)}
                ml_result = res.label

                # Get top contributing terms
                feature_names = vectorizer.get_feature_names_out()
                if hasattr(X, 'toarray'):
                    X_dense = X.toarray()[0]
                else:
                    X_dense = X.toarray() if hasattr(X, 'toarray') else X
                top_indices = X_dense.argsort()[-10:][::-1]
                res.top_terms = [
                    feature_names[i]
                    for i in top_indices
                    if feature_names[i] in combined_text.lower()
                ][:5]
    except Exception:
        pass

    # If no ML model or failed, set default
    if not res.label:
        res.label = "legitimate"
        res.probabilities = {"legitimate": 0.5, "phishing": 0.3, "spam": 0.2}

    # BEC / Social Engineering Detection
    all_bec_signals = []

    # Urgency language
    urgency_signals = detect_urgency_signals(combined_text)
    all_bec_signals.extend(urgency_signals)

    # Payment diversion
    payment_signals = detect_payment_diversion_signals(combined_text)
    all_bec_signals.extend(payment_signals)

    # Gift card / wire transfer
    gift_signals = detect_gift_card_signals(combined_text)
    all_bec_signals.extend(gift_signals)

    # Credential harvesting
    cred_signals = detect_credential_harvesting_signals(combined_text)
    all_bec_signals.extend(cred_signals)

    # Fake invoice patterns
    invoice_signals = detect_invoice_patterns_signals(combined_text)
    all_bec_signals.extend(invoice_signals)

    # Executive impersonation
    exec_signals = detect_exec_impersonation(display_name, from_addr, reply_to)
    all_bec_signals.extend(exec_signals)

    # Confidentiality requests
    conf_signals = detect_confidentiality_requests(combined_text)
    all_bec_signals.extend(conf_signals)

    # Add signals to result
    for sig in all_bec_signals:
        res.add_signal(
            name=sig.name,
            severity=sig.severity,
            weight=sig.weight,
            evidence=sig.evidence,
            category=sig.category,
        )

    # Build bec_patterns list for UI
    res.bec_patterns = [{"type": s.name, "evidence": s.evidence} for s in all_bec_signals]

    # Add ML probability signal if phishing detected (threshold: 0.60 for signal, 0.80+ for high severity)
    # Handle numpy string keys in probabilities dict
    probs = res.probabilities
    phishing_key = next((k for k in probs.keys() if str(k) == "phishing"), None)
    phishing_prob = float(probs.get(phishing_key, 0.0)) if phishing_key else 0.0
    if ml_result == "phishing" or phishing_prob > 0.60:
        # Determine severity based on probability
        if phishing_prob >= 0.80:
            severity = Severity.high
        elif phishing_prob >= 0.70:
            severity = Severity.med
        else:
            severity = Severity.low

        res.add_signal(
            name="ml_phishing_probability",
            severity=severity,
            weight=min(0.9, phishing_prob),  # Cap weight at 0.9
            evidence=f"ML model detected phishing with probability {phishing_prob:.2f}",
            category="ml",
        )

    return res


# ---------------------------------------------------------------------------
# Model training
# ---------------------------------------------------------------------------

def train_model(data_dir: str | Path = None, model_path: str | Path = None) -> dict[str, Any]:
    """Train or update the content classification model.

    Auto-detects datasets in data_dir:
    - Nazario phishing corpus
    - SpamAssassin ham/spam
    - Enron email dataset

    Returns metrics dict.
    """
    from pathlib import Path

    import joblib
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import (
        classification_report,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
    )
    from sklearn.model_selection import train_test_split

    if data_dir is None:
        data_dir = Path(get_settings().data_dir) if hasattr(
            get_settings(), "data_dir"
        ) else Path("ml/data")
    else:
        data_dir = Path(data_dir)

    if model_path is None:
        model_path = MODEL_PATH
    else:
        model_path = Path(model_path)

    # Collect training data
    texts = []
    labels = []

    # Check for Nazario phishing corpus
    nazario_dir = data_dir / "nazario"
    if nazario_dir.exists():
        for item in nazario_dir.iterdir():
            if item.is_file():
                try:
                    content = item.read_text(errors='ignore')[:10000]
                    texts.append(content)
                    labels.append("phishing")
                except Exception:
                    pass

    # Check for SpamAssassin
    spam_dir = data_dir / "spamassassin"
    ham_dir = data_dir / "ham"

    if spam_dir.exists():
        for item in spam_dir.iterdir():
            if item.is_file():
                try:
                    content = item.read_text(errors='ignore')[:10000]
                    texts.append(content)
                    labels.append("phishing")  # SpamAssassin spam is phishing-like
                except Exception:
                    pass

    if ham_dir.exists():
        for item in ham_dir.iterdir():
            if item.is_file():
                try:
                    content = item.read_text(errors='ignore')[:10000]
                    texts.append(content)
                    labels.append("legitimate")
                except Exception:
                    pass

    # Check for Enron dataset
    enron_dir = data_dir / "enron"
    if enron_dir.exists():
        for item in enron_dir.glob("**/*.txt"):
            try:
                content = item.read_text(errors='ignore')[:10000]
                texts.append(content)
                labels.append("legitimate")
            except Exception:
                pass

    # If no data found, train on synthetic examples
    if len(texts) < 10:
        print("No training data found, training on synthetic examples...")
        texts, labels = _get_synthetic_data()

    if len(texts) == 0:
        raise ValueError("No training data available")

    # Stratified split
    unique_labels = set(labels)
    if len(unique_labels) < 2 or any(labels.count(label) < 2 for label in unique_labels):
        # Not enough samples for stratified split
        texts_train, texts_test, labels_train, labels_test = (
            texts,
            texts,
            labels,
            labels,
        )
    else:
        texts_train, texts_test, labels_train, labels_test = train_test_split(
            texts, labels, test_size=0.2, random_state=42, stratify=labels
        )

    # TF-IDF Vectorizer
    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=5000,
        lowercase=True,
        stop_words='english',
    )

    X_train = vectorizer.fit_transform(texts_train)
    X_test = vectorizer.transform(texts_test)

    # Logistic Regression with balanced class weights
    classifier = LogisticRegression(
        class_weight="balanced",
        max_iter=1000,
        random_state=42,
    )

    classifier.fit(X_train, labels_train)

    # Predictions
    predictions = classifier.predict(X_test)

    # Metrics
    metrics = {
        "precision_weighted": precision_score(
            labels_test, predictions, average='weighted', zero_division=0
        ),
        "recall_weighted": recall_score(
            labels_test, predictions, average='weighted', zero_division=0
        ),
        "f1_weighted": f1_score(
            labels_test, predictions, average='weighted', zero_division=0
        ),
        "classification_report": classification_report(labels_test, predictions, zero_division=0),
        "confusion_matrix": confusion_matrix(labels_test, predictions).tolist(),
        "training_samples": len(texts_train),
        "test_samples": len(texts_test),
    }

    # Print metrics
    print("\n" + "="*60)
    print("CONTENT CLASSIFICATION MODEL METRICS")
    print("="*60)
    print(metrics["classification_report"])
    print(f"\nPrecision (weighted): {metrics['precision_weighted']:.4f}")
    print(f"Recall (weighted): {metrics['recall_weighted']:.4f}")
    print(f"F1 Score (weighted): {metrics['f1_weighted']:.4f}")
    print(f"\nTraining samples: {metrics['training_samples']}")
    print(f"Test samples: {metrics['test_samples']}")

    # Save model
    model_path.parent.mkdir(parents=True, exist_ok=True)
    model_data = {
        "vectorizer": vectorizer,
        "classifier": classifier,
    }
    joblib.dump(model_data, model_path)
    print(f"\nModel saved to: {model_path}")

    return metrics


def _get_synthetic_data() -> tuple[list[str], list[str]]:
    """Generate synthetic training data for fallback model."""
    # Legitimate emails
    legitimate = [
        "Dear Customer, Thank you for your purchase. Your order has been shipped.",
        "Team meeting scheduled for tomorrow at 10 AM. Please review the agenda.",
        "Your subscription has been renewed successfully. Thank you for being a customer.",
        "Monthly report: Sales increased by 15% this quarter. See attached details.",
        "Invoice attached for your records. Payment due within 30 days.",
        "Welcome to our service! Here are the getting started guides.",
        "Your package has been delivered. Tracking number: 123456789.",
        "Conference call scheduled for Thursday. Dial-in details below.",
    ]

    # Phishing emails
    phishing = [
        "URGENT: Your account will be suspended. Verify now at secure-login.verify.com",
        "UNUSUAL SIGN-IN DETECTED. Click to verify your password immediately.",
        "Account access issue reported. Update your credentials to prevent suspension.",
        "Payment failed - update your card details in the portal now.",
        "Security alert: Sign-in from unknown location. Confirm this was you.",
        "Your invoice has failed to process. Update banking details attached.",
        "Gift card required for verification. Contact support with card details.",
        "Wire transfer needed for immediate processing. Send to provided account.",
        "Limited time offer: Verify your account to receive bonus points.",
        "Password reset required. Click link to secure your account now.",
    ]

    texts = legitimate + phishing
    labels = ["legitimate"] * len(legitimate) + ["phishing"] * len(phishing)

    return texts, labels


if __name__ == "__main__":
    train_model()
