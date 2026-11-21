# MailTrace: AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform

> **A hackathon solution for email forensics, threat detection, and attribution analysis**

---

## Table of Contents

- [Architecture](#architecture)
- [Features](#features)
- [Setup (Arch Linux)](#setup-arch-linux)
- [Demo Script](#demo-script)
- [Limitations](#limitations)

---

## Architecture

```mermaid
graph TD
    subgraph Frontend
        A[React + Vite + TS] --> B[API Client]
        B --> C[FastAPI Client]
    end
    
    subgraph Backend
        C --> D[FastAPI Server]
        D --> E[SQLite Database]
        D --> F[Analysis Pipeline]
        
        subgraph Pipeline
            F --> G[Parser & Header Forensics]
            F --> H[SPF/DKIM/DMARC Auth]
            F --> I[Origin Trace]
            F --> J[IP Intelligence]
            F --> K[Domain Intelligence]
            F --> L[URL/Attachment Analysis]
            F --> M[Content ML + BEC Rules]
            F --> N[Scoring & Verdict]
            F --> O[Graph Builder]
            F --> P[Campaign Correlation]
        end
        
        subgraph Forensics
            Q[Evidence Store<br/>data/evidence/<sha256>.eml]
            R[Audit Log<br/>(hash-chained)]
            S[PDF Report Generator]
        end
        
        E --> Q
        E --> R
        D --> S
    end
    
    subgraph External
        T[GeoIP2 Offline<br/>ip-api.com Fallback]
        U[Tor Exit List Cache]
        V[DNS/MX/WHOIS]
    end
    
    J --> T
    J --> U
    K --> V
```

---

## Features

### Detection & Analysis
- **Phishing Detection**: NLP + ML classifier (TF-IDF + Logistic Regression)
- **Spoofing & Impersonation**: Header anomalies, domain lookalikes
- **BEC (Business Email Compromise)**: Urgency patterns, executive impersonation
- **Malware Delivery**: Dangerous attachments, double extensions

### Authentication
- SPF verification with alignment check
- DKIM signature verification
- DMARC policy parsing and evaluation

### Origin Tracing
- Received header chain reconstruction
- Verified vs claimed hop differentiation
- GeoIP location with confidence scoring
- Tor exit, VPN, and cloud hosting detection

### Domain Intelligence
- WHOIS age and registrar lookup
- DNS record analysis (MX, TXT)
- Lookalike domain detection (Levenshtein + homoglyphs)
- Punycode decode and comparison

### Campaign Correlation
- IOC graph (nodes: email, IP, domain, URL, hash)
- Connection-based campaign clustering
- TF-IDF similarity for additional grouping

### Forensics & Privacy
- Hash-chained audit log (tamper-evident)
- Evidence file storage (SHA-256 named, read-only)
- PII masking option
- Configurable retention policy

---

## Setup (Arch Linux)

### 1. Install System Dependencies

```bash
# Install Python 3.12 and build tools
sudo pacman -S python python-pip python-virtualenv build-essential

# Install Node.js and npm (for frontend)
sudo pacman -S nodejs npm
```

### 2. Clone and Initialize

```bash
git clone <repo-url>
cd mailtrace

# Create virtual environment
uv venv
source .venv/bin/activate

# Install dependencies
uv pip install -e ".[dev]"
```

### 3. Install Frontend Dependencies

```bash
cd frontend
npm install
cd ..
```

### 4. Create Environment File

```bash
cp .env.example .env
# Edit .env with your settings if needed
```

### 5. Generate Sample Data (Optional)

```bash
make samples
```

### 6. Run the Application

**Two terminals required:**

```bash
# Terminal 1: Backend API
make dev-backend
# Or: uvicorn app.main:app --reload --app-dir backend --host 0.0.0.0 --port 8000

# Terminal 2: Frontend
make dev-frontend
# Or: cd frontend && npm run dev
```

The application will be available at:
- Frontend: http://localhost:5173
- API: http://localhost:8000

### 7. Run Tests

```bash
make test
# Or: pytest -q
```

### 8. Train ML Model (Optional)

```bash
make train
```

---

## Demo Script

> A 3-4 minute demonstration walkthrough:

### Step 1: Dashboard Overview
Navigate to **Dashboard**. Show:
- Total emails analyzed
- Verdict distribution (legitimate, suspicious, high-risk)
- Top origin countries
- Timeline of email submissions

### Step 2: Analyze a Phishing Email
Navigate to **Analyze** page:
- Upload `phish_bank_lookalike.eml`
- Show verdict banner: **High-risk 91%**
- Display reasons: lookalike domain, SPF fail, mismatched link, urgency language

### Step 3: Trace Map Analysis
On the email detail page:
- Show the **Trace Map** with hop markers
- Explain **verified region vs claimed** distinction
- Discuss confidence scoring (e.g., "98% confidence - Tor exit detected at origin")

### Step 4: BEC Detection
Upload `bec_ceo_wire.eml`:
- Show verdict: **High-risk (BEC)**
- Highlight executive impersonation tag
- Point out Reply-To mismatch

### Step 5: Campaign Correlation
Navigate to **Campaigns**:
- Show the 3 campaign_a*.eml emails clustered together
- Display shared Reply-To and origin IP
- Reveal the graph with connected nodes

### Step 6: Forensic PDF Report
- Download PDF from any high-risk email
- Show the cover page with SHA-256
- Scroll through findings, authentication results, trace tables
- Demonstrate **Chain of Custody** verification
- Point out the attribution disclaimer in footer

---

## Limitations

1. **Probabilistic Attribution**: IP geolocation reflects infrastructure, not actor location. VPN/Tor/Cloud services obscure true origin.

2. **Offline Mode**: Demo data relies on cached fixtures. Real analysis requires network connectivity for DNS, whois, and live GeoIP lookups.

3. **ML Model Simplicity**: The fallback model is trained on synthetic data. Real-world accuracy varies with training data quality.

4. **Confidence Scoring**: Risk scores are weighted aggregations, not probabilities. False positives/negatives may occur.

5. **Attachment Analysis**: Only checks filename/MIME type. No sandbox execution for malware detection.

6. **URL Analysis**: Default is to analyze URLs without fetching. Redirect resolution is optional for safety.

7. **WHOIS Data**: Privacy protection services may hide true registrant info.

8. **Lookalike Detection**: Levenshtein distance of ≤2 may miss sophisticated homograph attacks.

---

## Tech Stack

| Layer | Choice |
|-------|--------|
| Language | Python 3.12 |
| Package Manager | uv |
| API | FastAPI + Uvicorn |
| Database | SQLite via SQLAlchemy 2.x |
| ML | scikit-learn (TF-IDF + LogisticRegression) |
| Graph | networkx (backend), cytoscape.js (frontend) |
| Frontend | React + Vite + TypeScript |
| PDF | ReportLab |

---

## Project Structure

```
mailtrace/
├── backend/
│   └── app/
│       ├── main.py              # FastAPI entry point
│       ├── config.py            # Settings from env vars
│       ├── db.py                # SQLAlchemy session
│       ├── models.py            # ORM models
│       ├── pipeline.py          # Analysis orchestrator
│       ├── analyzers/           # Individual analyzers
│       ├── graph/               # IOC graph builder
│       ├── forensics/           # Evidence + PDF reports
│       └── routers/             # API endpoints
├── frontend/
│   ├── src/
│   │   ├── pages/               # React pages
│   │   ├── components/          # Reusable components
│   │   ├── api/                 # API client
│   │   └── types/               # TypeScript types
│   └── ...
├── ml/
│   ├── train.py                 # Model training
│   └── models/                  # Saved .joblib files
├── samples/                     # Demo .eml files
├── tests/                       # pytest tests
├── Makefile                     # Build commands
└── README.md
```

---

## CLI Commands

```bash
# Start development servers
make dev-backend    # Run FastAPI server
make dev-frontend   # Run Vite dev server
make dev            # Show both commands

# Generate sample emails
make samples

# Run tests
make test

# Train ML model
make train

# Clean build artifacts
make clean

# Purge expired data (retention policy)
python -m app.maintenance purge

# Verify audit chain
python -c "from app.forensics.custody import verify_audit_chain; print(verify_audit_chain())"
```

---

## Development

```bash
# Run linter
uv run ruff check

# Run linter with auto-fix
uv run ruff check --fix

# Run formatter
uv run ruff format

# Run all tests
uv run pytest -v
```

---

## License

This is a hackathon project for educational purposes.