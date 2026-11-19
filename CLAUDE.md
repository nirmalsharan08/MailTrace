# MailTrace: AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform

> Save this file as `CLAUDE.md` in the repo root. Claude Code reads it automatically.
> Then work through the **Phases** at the bottom one at a time, using the prompts provided.

---

## 1. Project goal (hackathon problem P7)

Build a platform that takes a raw email (`.eml`) and:

1. **Detects** phishing, spoofing, impersonation, BEC and fraud (NLP + ML + rules).
2. **Analyses headers**: Return-Path, Received chain, Message-ID, Reply-To, SPF, DKIM, DMARC.
3. **Traces origin**: finds the earliest reliable sending hop, geolocates the IP, flags VPN/Tor/cloud/proxy.
4. **Gathers domain intelligence**: WHOIS age, DNS/MX, registrar, lookalike detection.
5. **Correlates** emails into campaigns using a graph of domains, IPs, aliases and URLs.
6. **Reports**: analyst dashboard (score, trace map, graph) plus a forensic PDF with chain-of-custody.
7. **Respects privacy and evidence rules**: hashing, audit log, masking, retention.

Everything output is **confidence-based**. IP geolocation and attribution are probabilistic. Never claim certainty; always show confidence and the evidence behind it. State this limitation in the UI and the report.

---

## 2. Tech stack (do not change without asking)

| Layer | Choice |
|---|---|
| Language | Python 3.12 |
| Package manager | `uv` |
| API | FastAPI + Uvicorn |
| DB | SQLite via SQLAlchemy 2.x (single file, zero setup) |
| Email parsing | stdlib `email` + `BeautifulSoup4` + `tldextract` |
| Auth checks | `dkimpy` (DKIM), `pyspf` (SPF), `dnspython` (DNS/DMARC) |
| Domain intel | `python-whois`, `dnspython` |
| IP intel | `geoip2` with offline GeoLite2 City+ASN if present, fallback to `ip-api.com` (HTTP, free tier), Tor exit list |
| ML | `scikit-learn` (TF-IDF + LogisticRegression, plus a small engineered-feature model), `joblib` |
| Graph | `networkx` backend, `cytoscape.js` frontend |
| Frontend | React + Vite + TypeScript, `react-leaflet` (map), `cytoscape`, `recharts` |
| PDF reports | `reportlab` |
| Tests | `pytest` |

---

## 3. Repository layout

```
mailtrace/
├── CLAUDE.md
├── README.md
├── pyproject.toml
├── backend/
│   └── app/
│       ├── main.py                 # FastAPI app
│       ├── config.py               # settings (env vars)
│       ├── db.py                   # SQLAlchemy engine/session
│       ├── models.py               # ORM models
│       ├── schemas.py              # Pydantic models
│       ├── pipeline.py             # orchestrates all analyzers
│       ├── analyzers/
│       │   ├── parser.py           # .eml -> structured object
│       │   ├── headers.py          # header anomaly detection
│       │   ├── auth.py             # SPF / DKIM / DMARC
│       │   ├── origin.py           # Received-chain trace
│       │   ├── ipintel.py          # geo, ASN, Tor, hosting
│       │   ├── domainintel.py      # WHOIS, DNS, lookalikes
│       │   ├── urls.py             # link/attachment analysis
│       │   ├── content_ml.py       # NLP classifier + BEC rules
│       │   └── scoring.py          # final verdict + confidence
│       ├── graph/
│       │   ├── builder.py          # IOC graph
│       │   └── campaigns.py        # clustering emails into campaigns
│       ├── forensics/
│       │   ├── custody.py          # hashing + audit log (hash-chained)
│       │   └── report.py           # PDF generation
│       └── routers/
│           ├── analyze.py          # POST /api/analyze
│           ├── cases.py            # cases + campaigns
│           └── reports.py
├── ml/
│   ├── train.py                    # trains and saves model
│   ├── data/                       # datasets (gitignored)
│   └── models/                     # saved .joblib (gitignored)
├── samples/                        # demo .eml files (legit + attacks)
├── tests/
├── scripts/
│   ├── make_samples.py             # generates forged demo emails
│   └── fetch_tor_list.sh
└── frontend/                       # React app
```

---

## 4. Data model (SQLite)

- `emails`: id, sha256, received_at, subject, from_display, from_addr, return_path, reply_to, message_id, raw_path, verdict, risk_score, confidence, summary_json
- `hops`: id, email_id, index, from_host, from_ip, by_host, timestamp, is_private, is_trusted, geo_json
- `auth_results`: email_id, spf, dkim, dmarc, spf_aligned, dkim_aligned, details_json
- `iocs`: id, type (ip|domain|url|email|asn|hash), value, first_seen, last_seen, intel_json
- `email_iocs`: email_id, ioc_id, role (origin_ip|sender_domain|link|reply_to|...)
- `campaigns`: id, name, created_at, summary
- `campaign_emails`: campaign_id, email_id
- `audit_log`: id, ts, actor, action, email_id, prev_hash, entry_hash (**hash-chained**: each entry's hash includes the previous entry's hash)

---

## 5. Analysis pipeline (what `pipeline.py` does, in order)

1. **Ingest**: store raw bytes under `data/evidence/<sha256>.eml` (read-only, never modified). Compute SHA-256. Write an audit-log entry.
2. **Parse**: headers, text/HTML bodies, links, attachments (name, type, size, SHA-256; **never execute or open attachments**).
3. **Header forensics**: flags (see 6.1).
4. **Authentication**: SPF/DKIM/DMARC and alignment (see 6.2).
5. **Origin trace**: reconstruct Received chain, pick earliest reliable hop (see 6.3).
6. **IP intel** for each public hop IP (see 6.4).
7. **Domain intel** for sender, Return-Path, Reply-To and link domains (see 6.5).
8. **URL and attachment analysis** (see 6.6).
9. **Content ML**: classify body (see 6.7).
10. **Scoring**: combine everything into verdict + confidence + human-readable reasons (see 6.8).
11. **Graph update + campaign assignment** (see 7).
12. **Persist** the result and write an audit entry.

Every analyzer returns a typed result with `signals: list[Signal]`, where `Signal = {name, severity: info|low|med|high, weight, evidence: str}`. The scorer only consumes signals. This keeps explanations transparent.

---

## 6. Analyzer specifications

### 6.1 Header forensics (`headers.py`)
Raise a signal when:
- From domain != Return-Path domain, or != Reply-To domain.
- Display name contains a different email address or a known brand/exec name while the domain does not match.
- Message-ID domain does not match the From domain, or is missing or malformed.
- `Date` is far in the future/past, or earlier than the first Received timestamp.
- Received timestamps go backwards in time (use tolerance for clock skew).
- Only 0-1 Received headers on a mail that claims to be from a big provider.
- Multiple `From` headers, or header-injection patterns (embedded newlines, duplicate `To`).
- `X-Mailer`/`User-Agent` looks like a bulk-mailer or scripting library (PHPMailer, python smtplib, etc.).
- Free-mail sender (gmail/outlook/yahoo) claiming to be a corporate/exec identity.

### 6.2 Authentication (`auth.py`)
- **SPF**: use `pyspf` with the IP of the **first trusted hop** (the hop recorded by your receiving MTA), the envelope sender (Return-Path), and the HELO. Return pass/fail/softfail/neutral/none/permerror/temperror. If an existing `Authentication-Results` header is present, parse it too and note whether it came from a trusted authserv-id.
- **DKIM**: `dkim.verify(raw_bytes)`. Also capture the signing domain `d=` and selector `s=`. Check **alignment** (d= vs From domain, relaxed = same organisational domain via `tldextract`).
- **DMARC**: DNS TXT lookup at `_dmarc.<from-domain>`, parse `p=`, `sp=`, `pct=`, `adkim`, `aspf`. A DMARC "pass" requires SPF **or** DKIM pass **with alignment**. Report what policy would apply.
- All DNS lookups need timeouts (3s) and graceful failure. Cache with `functools.lru_cache`. Add an `OFFLINE_MODE` env flag that skips network lookups and uses cached or fixture data (important for demos with no wifi).

### 6.3 Origin trace (`origin.py`)
- Parse every `Received:` header: `from <helo> (<rdns> [<ip>]) by <host> with <proto> ; <timestamp>`. Use tolerant regexes; handle IPv4, IPv6, bracketed, and parenthesised IPs.
- The **top** Received is the most recent hop. Reverse the list to get chronological order (oldest first).
- Mark hops as: `private` (RFC1918, loopback, link-local, CGNAT 100.64/10), `trusted` (matches `TRUSTED_RELAYS` config such as your own domain's MX or known big providers), `suspicious` (HELO name doesn't resolve to or match the IP, or rDNS mismatch).
- **Earliest reliable sending node** = the earliest hop whose IP is public AND was recorded by a server the next hop trusts. Practical rule: walk from the newest hop backward and trust each "from" claim only while the hop that recorded it ("by") is trusted or already verified. The first untrusted "by" ends the trusted region; the "from" IP it recorded is the **last reliably-known** sender. Everything earlier is **claimed, not verified**. Show both clearly in the UI ("verified region" vs "claimed by sender").
- Also check `X-Originating-IP`, `X-Sender-IP`, and similar headers; mark them **unverified** (the sender can forge them).
- Output: ordered hop list with timestamps, per-hop delay, the chosen origin hop, and a `trace_confidence` (0-1) that drops with each unverified or forged-looking hop.

### 6.4 IP intelligence (`ipintel.py`)
For each public IP:
- Geo: country, region, city, lat/lon, ASN, org/ISP (GeoLite2 offline first, `ip-api.com` fallback).
- Reverse DNS (PTR).
- Flags: **Tor exit** (cached list from `https://check.torproject.org/torbulkexitlist`), **hosting/cloud** (ASN org keywords: Amazon, Google Cloud, Microsoft Azure, DigitalOcean, OVH, Hetzner, Linode, Vultr, Contabo, Cloudflare, etc.), **VPN/proxy** (ip-api `proxy`/`hosting` fields, ASN keywords like NordVPN, M247, Mullvad, etc.).
- Optional: DNSBL lookups (`zen.spamhaus.org`, `bl.spamcop.net`), clearly marked optional.
- **Geolocation confidence**: lower it sharply for hosting/VPN/Tor/CDN IPs (location reflects the datacenter, not the actor). The UI must say this.

### 6.5 Domain intelligence (`domainintel.py`)
For sender, Return-Path, Reply-To, and link domains:
- WHOIS: creation date, registrar, registrant country (often redacted), name servers. **Domain age < 30 days = high signal; < 90 days = medium.**
- DNS: A, MX, NS, TXT. Flag: no MX but sending mail, MX pointing at free/hosting provider, missing SPF record, wildcard weirdness.
- **Lookalike detection** against a configurable brand list (`brands.json`: your institution, SBI, HDFC, ICICI, Google, Microsoft, Amazon, PayPal, India Post, Income Tax India, etc.):
  - Levenshtein distance <= 2 on the registrable domain label.
  - Homoglyph/confusable normalisation (0/o, 1/l/i, rn/m, vv/w, Cyrillic lookalikes via `unicodedata` + a small confusables map).
  - Punycode (`xn--`) domains: decode and compare.
  - Brand-in-subdomain tricks (`paypal.com.evil.net`) and brand-in-path.
  - Combosquatting (`brand-secure-login.com`).
- All WHOIS/DNS calls: timeout, cache, graceful failure.

### 6.6 URL and attachment analysis (`urls.py`)
- Extract links from HTML (`<a href>`, forms `action`, images) and plain text.
- Flag: anchor text shows one domain but `href` goes to another; URL shorteners; IP-literal hosts; punycode; `@` in URL; excessive subdomains; non-standard ports; `data:` or `javascript:` URIs; open-redirect parameters (`?url=http...`); login/verify/update keywords with a non-brand domain.
- **Do not fetch the links** by default. Optional flag `SAFE_REDIRECT_RESOLVE` for HEAD-only redirect following with strict limits; default off.
- Attachments: dangerous extensions (`.exe .scr .js .vbs .iso .lnk .hta .docm .xlsm .html .htm .zip .rar .one`), double extensions (`invoice.pdf.exe`), MIME/extension mismatch, password-protected archives hint, SHA-256 for each.

### 6.7 Content ML + BEC rules (`content_ml.py`)
- **Model**: TF-IDF (word 1-2 grams + char 3-5 grams) on subject + body text, `LogisticRegression(class_weight="balanced")`. Output probability for classes: `legitimate`, `phishing`, `spam`. Keep it simple and explainable; expose top contributing n-grams for each prediction ("why flagged").
- **Training data** (user downloads these into `ml/data/`; see `ml/README` for URLs and format). Suggested sources:
  - Phishing: Nazario phishing corpus, Kaggle "Phishing Email Dataset".
  - Legit: Enron email dataset (sample), SpamAssassin public corpus (ham).
  - Write `ml/train.py` that auto-detects whichever datasets are present, stratified-splits, prints precision/recall/F1 and a confusion matrix, saves `ml/models/content.joblib`.
  - **Fallback**: if no data is present, ship a tiny model trained on the synthetic samples from `scripts/make_samples.py` so the app still runs.
- **Rule-based BEC / social-engineering layer** (regex + keyword lists, each produces a Signal):
  - Urgency: "urgent", "immediately", "within 24 hours", "account will be suspended".
  - Payment diversion: "change of bank details", "updated account number", "new IBAN".
  - Gift-card / wire-transfer requests, "keep this confidential", "I'm in a meeting, can't talk".
  - Credential harvesting: "verify your password", "confirm your login", "unusual sign-in".
  - Executive impersonation: display name matches a configured exec list (`execs.json`) but the address is external or free-mail.
  - Fake invoice / purchase-order language with attachments.
- Final output: `{label, probabilities, bec_patterns: [...], top_terms: [...]}`.

### 6.8 Scoring and verdict (`scoring.py`)
- Combine signals: `risk = 1 - Π(1 - w_i * s_i)` (noisy-OR), clamped 0-100 after scaling, where `w_i` is the signal weight and `s_i` the severity multiplier (info 0, low 0.25, med 0.6, high 1.0). Blend with the ML probability: `final = 0.6 * rules_risk + 0.4 * ml_phish_prob` (tunable in `config.py`).
- Verdict bands: `0-24 legitimate`, `25-49 suspicious`, `50-74 likely phishing/fraud`, `75-100 high-risk`. Sub-labels: `spoofed`, `impersonation`, `phishing`, `bec`, `malware-delivery`, `compromised-account` (when SPF/DKIM **pass** but content is high-risk and Reply-To differs, a hint of account takeover).
- Also output:
  - `confidence` (0-1): higher when many independent signals agree and when verification succeeded; lower when headers are missing/offline lookups failed.
  - `origin_assessment`: one of `compromised_account | spoofed_domain | anonymized_infrastructure | direct_actor_infrastructure | unknown`, with its own confidence.
  - `reasons`: the top 5 signals in plain English for the analyst.

---

## 7. Graph and campaign correlation

- `graph/builder.py`: nodes = email, sender address, domain, IP, ASN, URL, attachment hash, Reply-To. Edges = `sent_from`, `replies_to`, `originates_from_ip`, `in_asn`, `links_to`, `resolves_to`, `has_attachment`. Persist as the `iocs` / `email_iocs` tables and build a `networkx` graph on demand.
- `graph/campaigns.py`: group emails into campaigns when they share a strong IOC (same origin IP, same Reply-To, same attachment hash, same link domain) **or** subject/body TF-IDF cosine similarity > 0.8 within a time window. Use connected components over the shared-IOC graph, then merge with similarity edges. Name campaigns automatically (`Campaign-<n>: <most common brand/theme>`).
- API returns the graph in Cytoscape JSON (`elements: {nodes, edges}`), with node `type`, `risk`, and `size` by degree.

---

## 8. Forensics, privacy and legal safeguards

- **Evidence**: original `.eml` stored read-only, named by SHA-256. Never mutate it. All analysis operates on a parsed copy.
- **Audit log**: append-only, **hash-chained** (`entry_hash = SHA256(prev_hash || ts || actor || action || email_id)`). Provide `GET /api/audit/verify` that re-walks the chain and reports whether it has been tampered with.
- **Masking**: config flag `MASK_PII` redacts local-parts of email addresses, phone numbers and card-like numbers in UI/report output (`ab***@domain.com`). Raw evidence file remains untouched for authorised export.
- **Retention**: config `RETENTION_DAYS`; a CLI command `python -m app.maintenance purge` deletes expired emails and their derived data and logs the purge.
- **Attribution disclaimer**: every report and the dashboard footer says: *"Geolocation and attribution are probabilistic indicators, not proof of identity. Corroborate with ISP/legal process before action."*
- **Safety**: never open/execute attachments or visit links by default. No sending of any email.

---

## 9. API (FastAPI)

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/analyze` | multipart `.eml` upload (or raw text) -> full analysis JSON |
| GET | `/api/emails` | list with filters (verdict, date, campaign, min_score) |
| GET | `/api/emails/{id}` | full detail |
| GET | `/api/emails/{id}/trace` | hops + geo for the map |
| GET | `/api/emails/{id}/report.pdf` | forensic PDF |
| GET | `/api/graph` | whole IOC graph (Cytoscape JSON), optional `?campaign=` |
| GET | `/api/campaigns` | list campaigns with counts and summary |
| GET | `/api/campaigns/{id}` | detail |
| GET | `/api/stats` | dashboard numbers (verdict counts, top countries, top ASNs, timeline) |
| GET | `/api/audit/verify` | verify the audit chain |
| GET | `/api/health` | health + offline mode status |

Enable CORS for `http://localhost:5173`. All responses use Pydantic schemas. Return a clear JSON error for unparsable files.

---

## 10. Frontend (React + Vite + TS)

Pages (keep the UI clean and professional, dark theme, sidebar nav):

1. **Dashboard**: stat cards (total analysed, high-risk, suspicious, legit), verdict donut, top origin countries bar, timeline of emails per day, recent high-risk table.
2. **Analyze**: drag-and-drop `.eml` upload (plus a "Try a sample" dropdown that loads files from `/samples`). Shows a progress state, then navigates to the detail view.
3. **Email detail** (the hero screen):
   - Verdict banner: score gauge, label, confidence, one-line summary.
   - **Why flagged**: top reasons with severity chips.
   - **Auth panel**: SPF / DKIM / DMARC badges with alignment.
   - **Trace map** (Leaflet): numbered hop markers connected by a polyline, origin marker highlighted, popups with IP/ASN/ISP/flags. Show a "verified region vs claimed" legend.
   - **Hop table**: timestamp, from, by, IP, delay, flags (Tor/VPN/Cloud/Private).
   - **Domain intel cards**: age, registrar, lookalike match.
   - **Links and attachments** table with red flags.
   - **Content analysis**: highlighted suspicious phrases, BEC pattern tags, top ML terms.
   - Buttons: **Download forensic report (PDF)**, **View in graph**.
4. **Campaigns**: card list; detail shows member emails, shared IOCs and a mini graph.
5. **Graph explorer**: full Cytoscape graph, node colors by type, size by degree, click -> side panel with IOC details, filter by campaign/verdict.
6. **Audit**: shows the audit log and a "Verify integrity" button that calls `/api/audit/verify`.

Footer on every page: the attribution disclaimer from section 8.

---

## 11. Forensic PDF report (`forensics/report.py`, ReportLab)

Sections: cover (case ID, timestamp, analyst, SHA-256 of evidence) -> executive summary (verdict, score, confidence) -> findings (ranked signals) -> authentication results -> header analysis -> origin trace table + static map image or hop diagram -> IP and domain intelligence -> URLs and attachments -> content analysis -> campaign linkage -> chain-of-custody and audit excerpt -> methodology and limitations (probabilistic geolocation, offline lookups, etc.) -> appendix (raw headers).

---

## 12. Demo and sample data (`scripts/make_samples.py`)

Generate at least **8 `.eml` files** into `samples/`:

1. `legit_newsletter.eml`: clean, SPF/DKIM pass (fixture-based).
2. `legit_internal.eml`: normal internal mail.
3. `phish_bank_lookalike.eml`: `hdfc-secure-login.com` style domain, urgency, fake login link with mismatched anchor text.
4. `bec_ceo_wire.eml`: free-mail sender with CEO display name, urgent wire request, Reply-To mismatch.
5. `spoof_domain.eml`: forged From of a real domain, SPF fail, no DKIM, DMARC would reject.
6. `invoice_malware.eml`: fake invoice with `invoice.pdf.exe` / `.docm` attachment.
7. `tor_origin.eml`: Received chain with a Tor exit IP at origin (use a documented Tor exit IP from the cached list).
8. `campaign_a1.eml`, `campaign_a2.eml`, `campaign_a3.eml`: three different emails sharing a Reply-To and origin IP, so the graph shows a campaign cluster.

Use documentation IP ranges where a real IP isn't needed (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and a small **fixture file** (`samples/fixtures.json`) that maps those IPs/domains to fake geo, WHOIS and DNS results so the demo works fully offline and looks realistic (e.g., map fixture IPs to varied countries). Real analysis still works on real emails when online.

---

## 13. Coding rules for Claude Code

- Python: type hints everywhere, small functions, docstrings on public functions, `ruff` for lint/format.
- Every analyzer must **never crash the pipeline**: wrap external calls (DNS, WHOIS, HTTP) in try/except with timeouts and return partial results plus an `errors` list.
- No secrets in code. Config via env vars and `.env` (gitignored). Provide `.env.example`.
- Every analyzer gets at least one `pytest` test using the sample emails and fixtures. Run `pytest -q` after each phase and fix failures before moving on.
- Keep commits small, one per phase, with clear messages.
- After each phase, give a short summary: what was built, how to run/test it, what's next.
- Prefer clarity over cleverness. This is a hackathon: a working end-to-end demo beats perfect individual modules.

---

## 14. Phases (give these to Claude Code one at a time)

### Phase 0: Setup
> Read CLAUDE.md fully. Create the repo layout from section 3, `pyproject.toml` (uv, Python 3.12, dependencies from section 2), `.gitignore`, `.env.example`, and a FastAPI app with `/api/health`. Create the React + Vite + TypeScript app in `frontend/` with the dependencies from section 2. Verify both run. Commit.

### Phase 1: Parser + header forensics
> Implement `analyzers/parser.py` and `analyzers/headers.py` per sections 5, 6.1. Include `Signal` and result dataclasses/Pydantic models in `schemas.py`. Write tests using hand-written `.eml` strings. Commit.

### Phase 2: Authentication
> Implement `analyzers/auth.py` per 6.2 including `OFFLINE_MODE` and fixtures. Tests with mocked DNS. Commit.

### Phase 3: Origin trace + IP intel
> Implement `analyzers/origin.py` and `analyzers/ipintel.py` per 6.3 and 6.4, plus `scripts/fetch_tor_list.sh`. Include the verified-vs-claimed logic and trace confidence. Tests with multi-hop sample headers (IPv4, IPv6, private hops, forged hop). Commit.

### Phase 4: Domain intel + URLs/attachments
> Implement `analyzers/domainintel.py` (with `brands.json`) and `analyzers/urls.py` per 6.5 and 6.6. Lookalike tests: `paypa1.com`, `hdfc-secure-login.com`, `xn--` homoglyphs, `paypal.com.evil.net`. Commit.

### Phase 5: Content ML
> Implement `ml/train.py` and `analyzers/content_ml.py` per 6.7, including the BEC rule layer and `execs.json`. Provide the synthetic fallback model. Write `ml/README.md` explaining which datasets to download and where to place them. Print metrics. Commit.

### Phase 6: Scoring + pipeline
> Implement `analyzers/scoring.py` and `pipeline.py` per 5 and 6.8. Run the whole pipeline on every file in `samples/` and print a table of verdicts. Tune weights so legit mails score < 25 and attacks > 50. Commit.

### Phase 7: DB, custody, API
> Implement `db.py`, `models.py`, `forensics/custody.py` (hash-chained audit log + verify), and all routers in section 9 for analyze/emails/stats/audit. Test with `httpx`/TestClient. Commit.

### Phase 8: Graph + campaigns
> Implement `graph/builder.py` and `graph/campaigns.py` per section 7, plus `/api/graph` and `/api/campaigns`. Verify the three `campaign_a*.eml` samples cluster into one campaign. Commit.

### Phase 9: Samples
> Implement `scripts/make_samples.py` and `samples/fixtures.json` per section 12. Make sure everything works fully offline with `OFFLINE_MODE=1`. Commit.

### Phase 10: Frontend
> Build the frontend per section 10, page by page: Dashboard, Analyze, Email detail (with Leaflet map), Campaigns, Graph explorer, Audit. Use a typed API client. Dark, clean, professional UI. Run the backend and verify each page with sample data. Commit after each page.

### Phase 11: PDF report
> Implement `forensics/report.py` and `/api/emails/{id}/report.pdf` per section 11. Add the download button. Verify the PDF looks professional. Commit.

### Phase 12: Polish
> Add `MASK_PII`, retention purge command, the disclaimer footer, loading/error states, and a `Makefile` or `justfile` with `dev`, `test`, `samples`, `train`. Write `README.md` with setup, architecture diagram (mermaid), screenshots placeholder, and demo script. Run `ruff` and `pytest`. Commit.

---

## 15. Priority cut-lines (if time runs short)

**Must have (demo-critical):** Phases 0-3, 5 (even the fallback model), 6, 7 (analyze + emails), and the Email detail page with the trace map. That alone shows detection + header forensics + origin trace.

**Should have:** Domain intel/lookalikes (4), Dashboard, PDF report (11), samples (9).

**Nice to have:** Graph + campaigns (8), audit-verify UI, PII masking, retention.

---

## 16. Demo script (3-4 minutes)

1. Dashboard: "Here is our institution's email security view."
2. Upload `phish_bank_lookalike.eml`: verdict **High-risk 91%**, reasons list (lookalike domain 3 days old, SPF fail, mismatched link, urgency language).
3. Show the **trace map**: hop chain ending in a hosting provider in another country; explain "verified region vs claimed" and why we show **confidence**, not certainty.
4. Upload `bec_ceo_wire.eml`: show executive-impersonation + payment-diversion tags.
5. Open **Campaigns**: three emails clustered by shared Reply-To and IP; show the graph.
6. Download the **forensic PDF**; show the hash and the audit chain; click **Verify integrity**.
7. Close with the privacy and legal safeguards and the limitations slide.
