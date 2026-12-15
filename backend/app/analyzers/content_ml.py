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
    r"\burgent\b", r"\basap\b", r"\bimmediately\b", r"\bright away\b",
    r"\bwithin 24 hours\b", r"\bdeadline\b", r"\blimited time\b",
    r"\baccount will be suspended\b",
}

# Payment diversion patterns
PAYMENT_REDIRECTION_KEYWORDS = {
    r"change.*bank.*account", r"new.*account.*number", r"updated.*iban",
    r"new.*iban", r"bank.*details.*changed", r"swift.*updated",
}

# Gift card / wire transfer patterns
GIFT_CARD_PATTERNS = {
    r"gift.*card", r"wire.*transfer", r"transfer.*funds",
    r"send.*money", r"western.*union", r"moneygram",
}

# Credential harvesting patterns
CREDENTIAL_PATTERNS = {
    r"verify.*password", r"confirm.*login", r"unusual.*sign.?in",
    r"account.*(?:suspended|locked|compromised|restricted)",
    r"security.*alert.*(?:verify|click|confirm|login)",
    r"click.*to.*verify", r"reset.*your.*password", r"confirm.*account",
}

# Invoice / purchase order patterns (tuples of pattern, weight)
INVOICE_PATTERNS = {
    r"\binvoice\b": 0.15,
    r"purchase.*order": 0.2,
    r"po#": 0.2,
    r"po \d+": 0.2,
    r"payment.*overdue": 0.7,
    r"outstanding.*invoice": 0.7,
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
    for pattern, weight in INVOICE_PATTERNS.items():
        if re.search(pattern, text_lower, re.IGNORECASE):
            signals.append(Signal(
                name="fake_invoice",
                severity=Severity.high,
                weight=weight,
                evidence=f"Invoice/purchase order language: '{pattern}'",
                category="bec",
            ))
    return signals


def detect_exec_impersonation(
    display_name: str, from_addr: str, reply_to: str
) -> list[Signal]:
    """Detect executive impersonation: display name matches exec, address is external/free-mail."""
    signals = []
    if not display_name or not display_name.strip():
        return signals

    execs = load_execs()
    if not execs:
        return signals

    display_lower = display_name.strip().lower()
    exec_found = None
    for exec_name in execs:
        exec_lower = exec_name.strip().lower()
        if not exec_lower:
            continue
        if re.search(rf"\b{re.escape(exec_lower)}\b", display_lower):
            exec_found = exec_name
            break

    if exec_found and from_addr:
        from_domain = from_addr.split("@")[-1].lower() if "@" in from_addr else ""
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
        elif reply_to and "@" in reply_to:
            reply_domain = reply_to.split("@")[-1].lower()
            if reply_domain and reply_domain != from_domain:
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

                # Get top contributing terms weighted by class coefficient when available
                feature_names = vectorizer.get_feature_names_out()
                X_dense = X.toarray()[0] if hasattr(X, "toarray") else X
                if hasattr(classifier, "coef_") and classifier.coef_.shape[0] >= 1:
                    pred_idx = int(probs.argmax())
                    coef_idx = 0 if classifier.coef_.shape[0] == 1 else pred_idx
                    contrib = X_dense * classifier.coef_[coef_idx]
                    top_indices = contrib.argsort()[-15:][::-1]
                else:
                    top_indices = X_dense.argsort()[-15:][::-1]

                cleaned_terms: list[str] = []
                for idx in top_indices:
                    if X_dense[idx] <= 0:
                        continue
                    term = str(feature_names[idx]).split("__", 1)[-1].strip()
                    if term and term not in cleaned_terms and term.lower() in combined_text.lower():
                        cleaned_terms.append(term)
                    if len(cleaned_terms) >= 6:
                        break
                res.top_terms = cleaned_terms
    except Exception:
        pass

    # If no ML model or failed, set default
    if not res.probabilities:
        res.label = "legitimate"
        res.probabilities = {"legitimate": 0.5, "phishing": 0.3, "spam": 0.2}

    # BEC / Social Engineering Detection
    raw_bec_signals = (
        detect_urgency_signals(combined_text)
        + detect_payment_diversion_signals(combined_text)
        + detect_gift_card_signals(combined_text)
        + detect_credential_harvesting_signals(combined_text)
        + detect_invoice_patterns_signals(combined_text)
        + detect_exec_impersonation(display_name, from_addr, reply_to)
        + detect_confidentiality_requests(combined_text)
    )

    # Deduplicate by signal name so repeated urgency/invoice keywords don't stack artificially
    dedup_bec: dict[str, Signal] = {}
    for sig in raw_bec_signals:
        if sig.name not in dedup_bec or sig.weight > dedup_bec[sig.name].weight:
            dedup_bec[sig.name] = sig
    all_bec_signals = list(dedup_bec.values())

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

    # Add ML probability signal if phishing detected (threshold: 0.72 for signal, 0.85+ for high severity)
    probs = res.probabilities
    phishing_key = next((k for k in probs.keys() if str(k) == "phishing"), None)
    phishing_prob = float(probs.get(phishing_key, 0.0)) if phishing_key else 0.0
    if ml_result == "phishing" and phishing_prob > 0.72:
        if phishing_prob >= 0.85:
            severity = Severity.high
        elif phishing_prob >= 0.78:
            severity = Severity.med
        else:
            severity = Severity.low

        res.add_signal(
            name="ml_phishing_probability",
            severity=severity,
            weight=min(0.75, phishing_prob * 0.8),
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
    from sklearn.pipeline import FeatureUnion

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

    # TF-IDF Vectorizer (word 1-2 grams + char 3-5 grams per CLAUDE.md 6.7)
    vectorizer = FeatureUnion([
        (
            "word",
            TfidfVectorizer(
                ngram_range=(1, 2),
                max_features=4000,
                lowercase=True,
                stop_words="english",
            ),
        ),
        (
            "char",
            TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
                max_features=4000,
                lowercase=True,
            ),
        ),
    ])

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
    """Generate balanced synthetic training data for fallback model."""
    legitimate = [
        "Dear Customer, Thank you for your purchase. Your order has been shipped.",
        "Team meeting scheduled for tomorrow at 10 AM. Please review the agenda in Conference Room B.",
        "Your subscription has been renewed successfully. Thank you for being a customer.",
        "Monthly report: Sales increased by 15% this quarter. See attached summary.",
        "Your receipt for order #48291 is available in your billing portal.",
        "Welcome to our service! Here are the getting started guides and documentation.",
        "Your package has been delivered. Tracking number: 123456789.",
        "Conference call scheduled for Thursday. Dial-in details and slides are below.",
        "Daily Tech Brief: AI developments, cybersecurity research, and developer productivity.",
        "Quarterly planning meeting reminder: please bring Q3 metrics and Q4 roadmap.",
        "Your NVIDIA account password was changed. If you made this change, no further action is needed.",
        "Your paused Supabase project has been inactive for 90 days. Visit your dashboard to resume.",
        "Community quiz challenge: answer 5 technical questions to win developer swag.",
        "GitHub: A new personal access token was added to your account.",
        "Weekly digest: 4 pull requests merged and 2 issues closed in your repository.",
        "Hi Sarah, can we move our 1:1 sync from 2pm to 3pm this Wednesday?",
        "Your flight itinerary and boarding pass for Friday are confirmed.",
        "Thank you for attending today's webinar. Recording and slides are attached.",
        "Cloud billing statement for November is ready. No action required if autopay is enabled.",
        "Release notes v2.4.0: bug fixes, performance improvements, and updated API docs.",
    ]

    phishing = [
        "URGENT: Your account will be suspended within 24 hours. Verify now at hdfc-secure-login.com.",
        "UNUSUAL SIGN-IN DETECTED. Click to verify your password immediately or lose access.",
        "Account access issue reported. Update your credentials immediately to prevent suspension.",
        "Payment failed - update your credit card details in our verification portal now.",
        "Security alert: Sign-in from unknown location. Confirm your account at amazon-verify-account.com.",
        "Your invoice has failed to process. Open the attached invoice.pdf.exe and update banking details.",
        "Gift card required for urgent client verification. Buy $500 iTunes cards and send codes ASAP.",
        "Wire transfer of $250,000 needed immediately. "
        "Banking details changed, use new IBAN and keep confidential.",
        "Limited time offer: Verify your bank account within 24 hours to avoid suspension.",
        "Password reset required immediately. Click link to confirm your login credentials now.",
        "Action required: Your mailbox quota is full. "
        "Re-authenticate your password to continue receiving mail.",
        "I am in a meeting and cannot talk right now. "
        "Process this urgent wire transfer and keep it confidential.",
        "Dear Valued Customer, unusual activity detected on your HDFC Bank account. Verify login details.",
        "Failure to update your account will result in permanent service interruption. "
        "Visit service-update.net.",
        "Mandatory security protocol update: verify your credentials immediately at external portal.",
        "Outstanding invoice #INV-9921 overdue. Download attached .docm macro document to remit payment.",
        "CEO request: Do not share with anyone, need urgent transfer funds to updated vendor SWIFT.",
        "Exclusive dark web market offer, bitcoin only, contact on torchat for batch pricing.",
        "Your PayPal account has been limited. Confirm identity and SSN to restore access.",
        "HR payroll update: change of bank account details required before Friday disbursement.",
    ]

    texts = legitimate + phishing
    labels = ["legitimate"] * len(legitimate) + ["phishing"] * len(phishing)

    return texts, labels


if __name__ == "__main__":
    train_model()
