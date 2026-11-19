#!/usr/bin/env python3
"""Train the content classification model.

Auto-detects datasets in ml/data/ and trains a TF-IDF + LogisticRegression model.

Datasets to download:
- Nazario phishing corpus: https://www.nairb.net/phishing-corpus/
- SpamAssassin public corpus: https://spamassassin.apache.org/old/publiccorpus/
- Enron email dataset: https://www.cs.cmu.edu/~enron/

Place them in ml/data/ with structure:
ml/data/
  nazario/          - phishing emails
  spamassassin/     - spam emails
  ham/              - legitimate emails
  enron/            - legitimate emails

Or use the built-in synthetic data as fallback.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Add parent to path for imports
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.app.analyzers.content_ml import train_model


if __name__ == "__main__":
    data_dir = Path(__file__).parent / "data"
    model_path = Path(__file__).parent / "models" / "content.joblib"

    print(f"Data directory: {data_dir}")
    print(f"Model output: {model_path}")
    print(f"Contents of data dir: {list(data_dir.iterdir()) if data_dir.exists() else 'not found'}")

    try:
        metrics = train_model(data_dir, model_path)
        print("\nTraining completed successfully!")
        sys.exit(0)
    except Exception as e:
        print(f"\nTraining failed: {e}")
        sys.exit(1)