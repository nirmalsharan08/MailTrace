# MailTrace Content Classification Model

This directory contains the training code and models for the email content classifier.

## Model Architecture

- **Type**: TF-IDF + Logistic Regression
- **Features**: Word n-grams (1-2) + character n-grams (3-5)
- **Classes**: `legitimate`, `phishing`, `spam`
- **Class weight**: Balanced (handles imbalanced data)

## Datasets

You can download these free datasets for training:

### 1. Nazario Phishing Corpus
- Source: https://www.nairb.net/phishing-corpus/
- Content: ~17,000 phishing emails
- Note: Contains real phishing emails for research

### 2. SpamAssassin Public Corpus
- Source: https://spamassassin.apache.org/old/publiccorpus/
- Files needed:
  - `spamassassin/training_data.tar.gz` → extract to `ml/data/spamassassin/`
  - `spamassassin/ham_bayes.tar.gz` → extract to `ml/data/ham/`

### 3. Enron Email Dataset (Legitimate)
- Source: https://www.cs.cmu.edu/~enron/
- Extract to `ml/data/enron/`
- Provides realistic legitimate business emails

## Data Directory Structure

```
ml/data/
├── nazario/           # Phishing emails (from Nazario corpus)
├── spamassassin/      # Spam emails
├── ham/               # Legitimate emails (from SpamAssassin ham)
└── enron/             # Legitimate business emails
```

## Training

### Basic Training
```bash
python -m ml.train
```

### With Dataset Path
```bash
python ml/train.py
```

The training script will:
1. Auto-detect available datasets in `ml/data/`
2. Perform stratified train/test split (80/20)
3. Print precision, recall, F1 scores and confusion matrix
4. Save model to `ml/models/content.joblib`

### Fallback Mode

If no datasets are present (or less than 10 samples total), the script will train on synthetic examples so the application still works.

## Model Output

After training, check `ml/models/content.joblib` which contains:
- `vectorizer`: Trained TfidfVectorizer
- `classifier`: Trained LogisticRegression model

## Using the Model in Code

```python
from backend.app.analyzers.content_ml import analyze_content

result = analyze_content(
    subject="Important message",
    body_text="Please verify your account...",
    body_html="<html>...</html>",
    display_name="John Smith",
    from_addr="john@example.com",
    reply_to="reply@other.com"
)

print(f"Verdict: {result.label}")
print(f"Probabilities: {result.probabilities}")
print(f"BEC patterns: {result.bec_patterns}")
```

## BEC Detection

The content analyzer includes rule-based BEC detection:

- **Urgency language**: "urgent", "immediately", "within 24 hours"
- **Payment diversion**: "change bank details", "new IBAN"
- **Gift cards/wire transfers**: "gift card", "wire transfer"
- **Credential harvesting**: "verify password", "confirm login"
- **Executive impersonation**: Display name matches executive but email is external/free-mail
- **Fake invoices**: "invoice", "purchase order"
- **Confidentiality requests**: "keep this confidential", "do not share"