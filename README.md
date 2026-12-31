# EmailGuard

**Advanced SOC Email Analysis & Threat Intelligence Platform**

EmailGuard is a modular, Python/Flask-based Security Operations Center (SOC) platform built for analyzing suspicious emails, domains, IP addresses, URLs, file hashes, and quarantined file attachments. It combines safe static artifact inspection, network infrastructure checks (DNS, WHOIS, SSL/TLS), multi-provider threat intelligence integrations, explainable risk scoring, evidence-grounded AI insights, case management, and downloadable SOC PDF reports inside a dark cybersecurity interface.

---

## Table of Contents

- [1. Project Introduction](#1-project-introduction)
- [2. Features](#2-features)
- [3. Technology Stack](#3-technology-stack)
- [4. System Requirements](#4-system-requirements)
- [5. Installation Instructions](#5-installation-instructions)
- [6. API Configuration](#6-api-configuration)
- [7. How to Use EmailGuard](#7-how-to-use-emailguard)
- [8. Understanding Risk Scores](#8-understanding-risk-scores)
- [9. Project Structure](#9-project-structure)
- [10. Troubleshooting](#10-troubleshooting)
- [11. Security Guidelines](#11-security-guidelines)
- [12. FAQ](#12-faq)
- [13. Disclaimer](#13-disclaimer)

---

## 1. Project Introduction

### What is EmailGuard?
EmailGuard is a self-hosted web platform designed to streamline phishing triage and indicator enrichment. Instead of manually copying headers, extracting links, hashing attachments, and querying multiple threat intelligence portals across separate browser tabs, analysts can submit an email or individual indicator into one unified workflow.

### What Problem Does It Solve?
Phishing and malicious email campaigns remain a primary initial-access vector. Manual investigation is slow, error-prone, and risky if analysts accidentally open malicious links or attachments. EmailGuard automates static parsing, defangs dangerous indicators, calculates transparent risk scores, correlates Indicators of Compromise (IOCs) across cases, and compiles audit-ready PDF reports without ever executing uploaded files or directly visiting suspicious URLs from the server.

### Who Can Use It?
- **SOC Tier 1 / Tier 2 Analysts** performing day-to-day phishing triage and alert enrichment.
- **Incident Responders** correlating domains, IPs, URLs, and hashes across multiple suspicious messages.
- **Security Engineers & Students** studying email authentication (`SPF`, `DKIM`, `DMARC`), mail routing headers, and safe malware/phishing artifact triage.

### Purpose in SOC Operations
EmailGuard serves as a centralized triage workbench:
- Converts raw `.eml` and `.msg` files into structured forensic evidence.
- Automatically triggers internal SOC alerts on High (`60–79`) and Critical (`80–100`) findings.
- Tracks live operational telemetry (total analyses, malicious detections, safe emails, average analysis time, threat distribution, and 7-day activity) directly from the database.

---

## 2. Features

Every capability listed below is implemented in the current codebase:

- **Email Analysis (`.eml` and `.msg`)**: Parses RFC 5322 `.eml` emails via Python's `email` parser and Microsoft Outlook `.msg` files via `extract-msg`, with two included sample test fixtures (`samples/phishing_sample.eml` and `samples/benign_sample.eml`).
- **Email Header Analysis**: Extracts `From`, `To`, `Cc`, `Subject`, `Reply-To`, `Return-Path`, `Message-ID`, `Date`, chronological `Received` SMTP routing hops, and earliest public `Originating IP`.
- **SPF, DKIM, and DMARC Analysis**: Evaluates `Authentication-Results` and `Received-SPF` headers, detects `DKIM-Signature` presence, and identifies `From` vs `Return-Path`, `From` vs `Reply-To`, and display-name spoofing mismatches.
- **Phishing Detection**: Flags social engineering urgency keywords, HTML anchor-text vs `href` destination mismatches, high-risk TLDs, punycode (`xn--`) homographs, URL shorteners, raw IP URLs, `@` authority obfuscation, and open-redirect query parameters.
- **Domain Investigation**: Queries DNS records (`A`, `AAAA`, `MX`, `TXT`, `NS`, `CNAME`, SPF, `_dmarc`), WHOIS metadata (registrar, creation/expiration/updated dates, name servers, domain age), and port `443` X.509 SSL/TLS certificate details.
- **IP Address Investigation**: Validates IPv4 and IPv6 addresses, classifies public vs private/reserved ranges, performs reverse DNS (`PTR`) lookups, retrieves public GeoIP/ASN/ISP metadata (`ipwho.is`), and correlates threat intelligence.
- **URL Investigation**: Performs static URL structure and heuristic inspection without ever making outbound HTTP connections to the submitted target URL.
- **Hash Investigation**: Validates `MD5`, `SHA1`, and `SHA256` digests, correlates against locally quarantined attachments in the database, and queries configured threat intelligence APIs.
- **File Investigation**: Safely quarantines uploaded files under `uploads/` (never executed), calculates `MD5`/`SHA1`/`SHA256` and Shannon entropy, inspects leading magic bytes for masquerading executables (e.g., `MZ` PE headers disguised as `.pdf`), flags high-risk/double extensions, and reads `.zip` central directories without extracting archive contents.
- **IOC Extraction**: Automatically extracts and deduplicates IPv4/IPv6 addresses, domains, URLs, email addresses, and file hashes from email headers, bodies, HTML anchors, and attachments.
- **IOC Explorer**: Centralized searchable and filterable repository (filter by `IP`, `Domain`, `URL`, `Hash`, `Email`, and reputation `Malicious`, `Suspicious`, `Clean`, `Unknown`), featuring a JSON detail modal showing linked investigations and `CSV`/`JSON` export.
- **Threat Intelligence Integration**: Connects to VirusTotal, AbuseIPDB, URLScan.io, AlienVault OTX, GreyNoise, and Shodan using server-side encrypted API keys, sliding-window rate limiting, and database caching (`ThreatIntelCache`), while clearly distinguishing unconfigured/unavailable providers from `Clean` verdicts.
- **AI Insights**: Generates structured, evidence-grounded explanations of header, URL, attachment, and risk-scoring findings plus recommended SOC next steps. Works locally out of the box and can optionally enhance narratives through a configured OpenAI-compatible LLM endpoint. AI output is always separated from verified threat intelligence results.
- **Investigation History & Global Search**: Searchable/filterable archive of all investigations (`EG-YYYY-XXXX`) across UID, target, type, risk level, and status, plus top-bar global search across investigations and IOCs.
- **Case Management**: Track and update investigation workflow statuses (`Open`, `In Progress`, `Closed`, `False Positive`), manage unread SOC alert notifications, and record timestamped analyst notes on any case.
- **PDF Report Generation**: Generates formatted, multi-section SOC investigation reports in PDF format using ReportLab (`reports/EmailGuard_Report_<UID>.pdf`).

---

## 3. Technology Stack

| Layer | Technologies Used |
| :--- | :--- |
| **Backend Language & Framework** | Python 3.10+ (tested on 3.13), Flask (`>=3.1.0`), Flask Blueprints, Jinja2 |
| **Database & ORM** | SQLAlchemy (`>=2.0.0`), Flask-SQLAlchemy (`>=3.1.1`), SQLite (default), PostgreSQL-compatible via `DATABASE_URL` |
| **Security & Validation** | Flask-WTF / WTForms (CSRF protection), `cryptography` (Fernet API key encryption), `werkzeug.utils.secure_filename`, strict CSP & security headers |
| **Email & File Forensics** | Python `email` (`BytesParser`), `extract-msg`, `beautifulsoup4`, `bleach`, `tldextract`, `zipfile`, `hashlib` |
| **Network & DNS Inspection** | `dnspython`, `python-whois`, Python `socket` / `ssl`, `requests` |
| **Frontend & Visualization** | HTML5, CSS3 (custom dark cyber SOC theme), Vanilla JavaScript, Chart.js (self-hosted `chart.umd.min.js`) |
| **Reporting & Testing** | `reportlab` (PDF generation), `pytest` (unit & integration test suite), `python-dotenv` |
| **External APIs (Optional)** | VirusTotal API v3, AbuseIPDB API v2, URLScan.io API v1, AlienVault OTX API v1, GreyNoise Community API v3, Shodan API, OpenAI-compatible `/chat/completions` endpoint |

---

## 4. System Requirements

| Requirement | Details |
| :--- | :--- |
| **Operating System** | Windows 10/11, Linux (Ubuntu/Debian/RHEL/etc.), or macOS |
| **Python Version** | Python **3.10 or higher** recommended (developed and verified on Python **3.13.2**) |
| **Dependencies** | All Python packages listed in `requirements.txt` (installed inside a virtual environment) |
| **Disk & Memory** | Lightweight (~150 MB for virtual environment + packages, plus storage for quarantined samples in `uploads/`, SQLite DB in `instance/`, and PDFs in `reports/`) |
| **Internet Connection** | **Not required** for local static `.eml`/`.msg`/file/URL-structure parsing or PDF generation. **Required** for live DNS/WHOIS/SSL lookups, IP geolocation, and external Threat Intelligence API calls. |
| **API Keys** | **Optional**. EmailGuard starts and runs out of the box without any API keys; adding external keys enables external reputation enrichment. |

---

## 5. Installation Instructions

Follow these steps to set up EmailGuard locally.

### Step 1–3: Download or Clone and Open the Project Folder

**Using Git:**
```bash
git clone <your-repository-url> EmailGuard
cd EmailGuard
```

**If downloaded as a ZIP archive:**
1. Right-click the downloaded `.zip` file and extract it to a folder (for example, `EmailGuard`).
2. Open a terminal inside that extracted folder:
   - **Windows**: Open PowerShell or Command Prompt and run `cd path\to\EmailGuard`
   - **Linux / macOS**: Open Terminal and run `cd /path/to/EmailGuard`

### Step 4: Verify Python Installation

- **Windows (PowerShell / CMD):**
  ```powershell
  python --version
  ```
- **Linux / macOS:**
  ```bash
  python3 --version
  ```

### Step 5: Create a Python Virtual Environment

- **Windows (PowerShell / CMD):**
  ```powershell
  python -m venv .venv
  ```
- **Linux / macOS:**
  ```bash
  python3 -m venv .venv
  ```

### Step 6: Activate the Virtual Environment

- **Windows (PowerShell):**
  ```powershell
  .\.venv\Scripts\Activate.ps1
  ```
  > If PowerShell blocks script execution, either run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once or invoke `.\.venv\Scripts\python.exe` directly as shown in Step 10.
- **Windows (Command Prompt / CMD):**
  ```cmd
  .venv\Scripts\activate.bat
  ```
- **Linux / macOS:**
  ```bash
  source .venv/bin/activate
  ```

### Step 7: Install Dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### Step 8: Configure Environment Variables

Copy `.env.example` to `.env` and update values such as `SECRET_KEY`:

- **Windows (PowerShell):**
  ```powershell
  Copy-Item .env.example .env
  ```
- **Linux / macOS:**
  ```bash
  cp .env.example .env
  ```

Key variables in `.env` (all optional for local development, recommended for production):

| Variable | Description | Default |
| :--- | :--- | :--- |
| `FLASK_ENV` | Runtime environment label | `development` |
| `SECRET_KEY` | Flask session and CSRF signing key (set a long random string in production) | Built-in dev fallback |
| `DATABASE_URL` | SQLAlchemy database URI (SQLite or PostgreSQL e.g. `postgresql+psycopg2://...`) | `sqlite:///instance/emailguard.db` |
| `EMAILGUARD_MASTER_KEY` | 32-byte URL-safe Fernet key for encrypting API keys in DB | Auto-generated in `instance/.master.key` |
| `MAX_UPLOAD_MB` | Maximum upload size in megabytes for email/file submissions | `25` |
| `ANALYST_NAME` | Optional default analyst profile name (leave empty to prompt each user) | Empty (`Enter your name`) |
| `SOC_ENVIRONMENT` | Environment subtitle shown in profile menu | `Production SOC` |
| `FLASK_HOST` | Host interface passed in `run.py` | `127.0.0.1` |
| `FLASK_PORT` | Port passed in `run.py` | `5000` |
| `FLASK_DEBUG` | Enable Flask debug reloader (`true` / `false`) | `false` |

### Step 9: Database Initialization

No manual migration command is required. When EmailGuard starts, `create_app()` automatically:
1. Creates `instance/`, `uploads/`, `reports/`, and `samples/` if missing.
2. Runs `db.create_all()` to initialize all database tables.
3. Seeds default provider configuration metadata and application settings.

### Step 10: Start the Application

- **Windows (PowerShell):**
  ```powershell
  .\.venv\Scripts\python.exe run.py
  ```
  *(To use a custom port such as `5050` in PowerShell: `$env:FLASK_PORT='5050'; .\.venv\Scripts\python.exe run.py`)*
- **Linux / macOS:**
  ```bash
  python run.py
  ```
  *(To use a custom port such as `5050`: `FLASK_PORT=5050 python run.py`)*

Open your browser and visit `http://127.0.0.1:5000` (or `http://127.0.0.1:5050` if you set `FLASK_PORT=5050`).

### Optional: Run the Automated Test Suite

```bash
pytest -v
```

---

## 6. API Configuration

All external Threat Intelligence and AI LLM integrations are **optional**. If an API key is not configured, EmailGuard reports `"Not Configured"` instead of fabricating verdicts.

You can configure keys in **two ways**:
1. **Web UI (Recommended)**: Navigate to **API Configuration** (`/api-config`) in the left sidebar. Keys are encrypted at rest with Fernet (`cryptography`) inside the database and are never returned to frontend JavaScript.
2. **Environment File (`.env`)**: Add keys to `.env` before the first run so they are imported and encrypted on initial database bootstrap.

| Service Name | Purpose in EmailGuard | Where to Obtain Key | Configuration Location / Env Var | Requirement |
| :--- | :--- | :--- | :--- | :--- |
| **VirusTotal API v3** | Multi-engine detection counts and reputation for file hashes, URLs, domains, and IPs | [virustotal.com](https://www.virustotal.com/) (Account → API Key) | UI: `API Configuration` → **VirusTotal API v3**<br>Env: `VIRUSTOTAL_API_KEY` | Optional |
| **AbuseIPDB API v2** | IP abuse confidence score (`0–100%`), abuse report counts, ISP, usage type, Tor flag | [abuseipdb.com](https://www.abuseipdb.com/) (Account → API) | UI: `API Configuration` → **AbuseIPDB API v2**<br>Env: `ABUSEIPDB_API_KEY` | Optional |
| **URLScan.io API** | Historical sandbox scan search and malicious verdict checks for URLs, domains, and IPs | [urlscan.io](https://urlscan.io/) (Settings → API) | UI: `API Configuration` → **URLScan.io API**<br>Env: `URLSCAN_API_KEY` | Optional |
| **AlienVault OTX** | Threat pulse correlation across IPs, domains, URLs, and file hashes | [otx.alienvault.com](https://otx.alienvault.com/) (Settings → OTX Key) | UI: `API Configuration` → **AlienVault OTX**<br>Env: `ALIENVAULT_OTX_API_KEY` | Optional |
| **GreyNoise Community / API** | Identifies whether an IP is benign/RIOT infrastructure or widespread internet scanner noise | [greynoise.io](https://www.greynoise.io/) (Account → API Key) | UI: `API Configuration` → **GreyNoise Community / API**<br>Env: `GREYNOISE_API_KEY` | Optional |
| **Shodan API** | Optional host lookup for open ports, hostnames, banners, and known CVEs on IPs | [shodan.io](https://account.shodan.io/) (Account → API Key) | UI: `API Configuration` → **Shodan API**<br>Env: `SHODAN_API_KEY` | Optional |
| **AI Insights LLM** | Optional OpenAI-compatible `/chat/completions` integration to enrich narrative summaries | Your OpenAI or compatible LLM provider dashboard | UI: `API Configuration` → **AI Insights LLM (Optional)** (`API Key`, `Base URL`, `Model`)<br>Env: `AI_API_KEY`, `AI_API_BASE_URL`, `AI_MODEL` | Optional |
| **WHOIS / DNS / TLS Resolvers** | Native DNS queries, WHOIS registration lookups, and X.509 SSL certificate inspection | Built-in (`dnspython`, `python-whois`, `ssl`) | No key required (always active) | Built-in |

> Each provider card in **API Configuration** also allows toggling **Provider Enabled**, adjusting **Rate Limit (req/min)**, or clicking **Clear Key** to wipe a saved secret.

---

## 7. How to Use EmailGuard

### 1. Upload and Analyze an Email
1. Click **New Investigation** in the left sidebar (`/investigations/new`).
2. Drag and drop an `.eml` or `.msg` file onto the upload dropzone (or click to browse), then click **Analyze Email**.
   - *Quick Test*: Click **Analyze Phishing Sample .eml** or **Analyze Benign Sample .eml** below the upload form to run the live analyzer on the included fixtures in `samples/`.
3. **Interpreting Results**:
   - **Email Details Card**: Shows `Subject`, `From` (with a warning icon if spoofing/mismatch occurs), `To`, `Date`, `Size`, and primary attachment summary. Click **View Raw Email** to read sanitized source headers/body safely, or **Download Report** for a PDF.
   - **Risk Verdict Banner**: Displays the `0–100` radial score gauge, risk level (`Low`, `Medium`, `High`, `Critical`), threat category tag, and top triggering rules.
   - **7 Analysis Tabs**: Review **Analysis Results** (6-card summary), **Header Analysis** (SPF/DKIM/DMARC and SMTP `Received` hops), **URL Analysis**, **Attachment Analysis**, **IOC Extraction**, **Threat Intelligence**, and **AI Insights**.

### 2. Investigate a Domain
1. Open **Domain Investigation** (`/domain`).
2. Enter a hostname without `http://` or paths (for example, `example.com`) and click **Investigate Domain**.
3. Open the generated case to inspect DNS (`A`, `AAAA`, `MX`, `TXT`, `NS`, `CNAME`, SPF, DMARC), WHOIS creation/expiration age, SSL/TLS issuer/expiry, and external domain reputation.

### 3. Investigate an IP Address
1. Open **IP Investigation** (`/ip`).
2. Enter an IPv4 or IPv6 address (for example, `8.8.8.8`) and click **Investigate IP**.
3. Inspect public/private classification, reverse PTR hostname, country/city, ASN/ISP/organization, and AbuseIPDB, VirusTotal, GreyNoise, Shodan, and OTX results.

### 4. Analyze URLs Safely
1. Open **URL Investigation** (`/url`).
2. Enter a full `http://` or `https://` URL and click **Analyze URL Safely**.
3. Review structural risk flags (raw IP host, `@` credential trick, punycode, suspicious TLD, shortener, phishing keywords, open-redirect query parameters) and external VirusTotal/URLScan/OTX verdicts. EmailGuard never connects directly to the submitted URL.

### 5. Investigate File Hashes
1. Open **Hash Investigation** (`/hash`).
2. Enter an `MD5` (32 hex chars), `SHA1` (40 hex chars), or `SHA256` (64 hex chars) digest and click **Lookup Hash**.
3. View local matches against previously quarantined attachments plus VirusTotal and AlienVault OTX findings.

### 6. Analyze Suspicious Files Safely
1. Open **File Investigation** (`/file`).
2. Upload an artifact (up to `MAX_UPLOAD_MB`, default `25 MB`) and click **Inspect File Safely**.
3. Review computed `MD5`/`SHA1`/`SHA256` hashes, Shannon entropy, magic-byte signature verification, double-extension warnings, `.zip` inner payload inspection, and VirusTotal hash lookup. Uploaded files are quarantined in `uploads/` and never executed.

### 7. Explore Extracted IOCs
1. Open **IOC Explorer** (`/iocs`).
2. Filter indicators by text query, category (`IP`, `DOMAIN`, `URL`, `HASH`, `EMAIL`), or reputation (`Malicious`, `Suspicious`, `Clean`, `Unknown`).
3. Click **View** on any row to open the IOC detail modal showing timestamps, provider telemetry, and linked investigations. Click **Export CSV** or **Export JSON** to export filtered indicators.

### 8. View Threat Intelligence Results
1. Open **Threat Intelligence** (`/threat-intelligence`) to check provider readiness (`Active`, `Disabled`, or `Not Configured`), view recently cached lookups, or run an ad-hoc multi-provider lookup across `IP`, `DOMAIN`, `URL`, or `HASH`.

### 9. Manage Cases & Generate PDF Investigation Reports
1. Open **Investigation History** (`/investigations`) or open any investigation detail page (`/investigations/<UID>`).
2. Update workflow status (`Open`, `In Progress`, `Closed`, `False Positive`) and add timestamped analyst notes.
3. Click **Download Report** on an investigation page—or open **Reports** (`/reports`) and click **PDF**—to download `EmailGuard_Report_<UID>.pdf` containing executive summary, headers, URLs, attachments, correlated IOCs, threat intel findings, risk rules, AI insights, and analyst notes.

---

## 8. Understanding Risk Scores

EmailGuard calculates a deterministic, explainable **0–100** score in `app/analyzers/risk_scorer.py` by summing deduplicated points from triggered indicators and clamping the total to `[0, 100]`. Every score lists the exact contributing rules, severities, and point values in the **Explainable Risk Score Breakdown** panel.

### Risk Classification Bands

| Score Range | Risk Level | UI Theme | Recommended SOC Interpretation |
| :---: | :--- | :--- | :--- |
| **0 – 29** | **Low Risk** | Emerald / Green | No significant threat indicators detected; routine verification if needed. |
| **30 – 59** | **Medium Risk** | Amber / Yellow | Moderate anomalies (e.g., archive attachment, missing policy, suspicious keywords/TLD); requires analyst review before release. |
| **60 – 79** | **High Risk** | Red / Crimson | Strong spoofing, malicious attachment, or confirmed phishing indicators; automatically triggers an unread SOC Alert. Quarantine/block recommended. |
| **80 – 100** | **Critical Risk** | Red / Crimson | Multiple severe indicators combined (e.g., auth failure + malicious payload/link + threat intel hit); triggers SOC Alert. Immediate containment recommended. |

### Implemented Scoring Signal Examples

- **Email Authentication & Spoofing**: SPF Fail (`+25`), SPF SoftFail (`+15`), DKIM Fail (`+20`), DMARC Fail (`+25`), From vs Return-Path mismatch (`+22`), From vs Reply-To mismatch (`+20`), Display-name spoofing (`+25`), Social engineering urgency phrases (`+12`).
- **URL Structure**: Credential `@` obfuscation (`+35`), Raw IP literal host (`+30`), HTML link-text vs destination mismatch (`+30`), Punycode `xn--` (`+25`), High-risk TLD (`+20`), URL shortener (`+18`), Phishing lure keywords (`+12` to `+18`), Open redirect parameter (`+15`), Unencrypted HTTP with login keywords (`+15`), Deep subdomain nesting (`+10`).
- **Domain Signals**: Newly registered domain `< 30` days (`+30`) or `< 90` days (`+15`), Punycode (`+25`), High-risk TLD (`+20`), Brand/lure keywords (`+18`), Missing SPF (`+8`), Missing DMARC (`+8`).
- **File & Attachment Signals**: Executable masquerading / `MZ` magic mismatch (`+50`), Suspicious extension `.exe`/`.ps1`/`.vbs`/`.hta`/etc. (`+30` to `+45`), Suspicious payload inside `.zip` (`+45`), Local suspicious attachment hash match (`+40`), Double-extension filename (`+25`), Archive container (`+18` to `+20`), High entropy `>= 7.3` (`+15`).
- **Threat Intelligence Verdicts**: Any configured provider returning `Malicious` (`+35` per provider rule) or `Suspicious` (`+18` per provider rule).

---

## 9. Project Structure

```text
EmailGuard/
├── app/
│   ├── __init__.py                   # Flask app factory, blueprints, security headers, context injection
│   ├── extensions.py                 # SQLAlchemy and CSRFProtect instances
│   ├── analyzers/                    # Static and network forensic analyzers
│   │   ├── domain_analyzer.py        # DNS, WHOIS, SSL/TLS, and domain heuristics
│   │   ├── email_analyzer.py         # .eml and .msg parser, header auth, routing hops, links
│   │   ├── file_analyzer.py          # Hashing, entropy, magic bytes, safe ZIP inspection
│   │   ├── hash_analyzer.py          # Local attachment hash correlation
│   │   ├── ioc_extractor.py          # IP, domain, URL, email, and hash extraction
│   │   ├── ip_analyzer.py            # IPv4/IPv6 classification, PTR, and GeoIP/ASN
│   │   ├── risk_scorer.py            # Explainable 0–100 risk engine
│   │   └── url_analyzer.py           # Safe static URL pattern and redirect parameter analysis
│   ├── intelligence/                 # Official external Threat Intelligence clients
│   │   ├── base.py                   # Credential decryption, RPM rate limiter, DB cache
│   │   ├── coordinator.py            # Multi-provider enrichment orchestrator
│   │   ├── virustotal.py             # VirusTotal API v3 client
│   │   ├── abuseipdb.py              # AbuseIPDB API v2 client
│   │   ├── urlscan.py                # URLScan.io API client
│   │   ├── alienvault_otx.py         # AlienVault OTX API v1 client
│   │   ├── greynoise.py              # GreyNoise Community API v3 client
│   │   └── shodan_client.py          # Shodan API client
│   ├── models/                       # SQLAlchemy ORM models
│   │   ├── alert.py                  # SOC alerts and unread notifications
│   │   ├── investigation.py          # Investigation, InvestigationNote, AttachmentRecord
│   │   ├── ioc.py                    # IOC, InvestigationIOC, ThreatIntelCache
│   │   └── settings.py               # APIConfig (encrypted keys) and AppSetting
│   ├── routes/                       # Modular Flask Blueprints
│   │   ├── main.py                   # Dashboard (/), Global Search (/search), Alerts, /health
│   │   ├── investigations.py         # New Investigation, Detail, History, Status & Notes
│   │   ├── analyzers_routes.py       # /domain, /ip, /url, /hash, /file
│   │   ├── ioc.py                    # /iocs, JSON detail, CSV/JSON export
│   │   ├── intelligence.py           # /threat-intelligence, /api-config
│   │   ├── reports.py                # /reports, PDF download
│   │   └── settings.py               # /settings
│   ├── services/                     # Orchestration, metrics, AI insights, PDF builder
│   │   ├── ai_insights_service.py    # Evidence-grounded local & optional LLM insights
│   │   ├── bootstrap.py              # Default provider and workspace setting initialization
│   │   ├── dashboard_service.py      # Live DB KPI metrics and chart aggregations
│   │   ├── investigation_service.py  # End-to-end analysis, persistence, and alert creation
│   │   └── report_service.py         # ReportLab SOC PDF report generator
│   ├── static/                       # CSS, JS, self-hosted Chart.js, and SOC visuals
│   ├── templates/                    # Jinja2 templates for all SOC views and error pages
│   └── utils/                        # Fernet encryption, defanging, formatting, input validators
├── instance/                         # Runtime SQLite database and Fernet .master.key (gitignored)
├── reports/                          # Generated PDF investigation reports (gitignored)
├── samples/                          # Included real .eml test fixtures (phishing & benign)
├── tests/                            # Pytest verification suite
├── uploads/                          # Quarantined uploaded email/file samples (gitignored)
├── ARCHITECTURE.md                   # Architecture & design reference
├── config.py                         # Application & Testing configuration classes
├── requirements.txt                  # Python dependencies
├── run.py                            # Local application entrypoint
├── .env.example                      # Environment variable template
└── .gitignore                        # Git exclusions for venv, DB, keys, uploads, reports
```

---

## 10. Troubleshooting

- **Python is not recognized in terminal**
  - *Windows*: Reinstall Python from [python.org](https://www.python.org/) and check **"Add Python to PATH"**, or try `py -m venv .venv`.
  - *Linux/macOS*: Use `python3` and install `python3-venv` if needed (e.g., `sudo apt install python3-venv`).
- **Dependency installation errors (`pip install -r requirements.txt`)**
  - Ensure your virtual environment is activated (`(.venv)` prompt visible) and run `pip install --upgrade pip setuptools` before retrying.
- **Application fails to start**
  - Verify `.venv` has all dependencies installed and run `.\.venv\Scripts\python.exe run.py` (Windows) or `python run.py` (Linux/macOS) from the project root folder (`EmailGuard/`).
- **Port conflict (`Address already in use` on port `5000` or `5050`)**
  - Another process is using that port. Launch EmailGuard on another port:
    - *Windows PowerShell*: `$env:FLASK_PORT='5055'; .\.venv\Scripts\python.exe run.py`
    - *Linux/macOS*: `FLASK_PORT=5055 python run.py`
- **Threat Intelligence shows `"Not Configured"`**
  - This is expected behavior when no API key is saved for that provider. Add your key under **API Configuration** (`/api-config`) or in `.env`.
- **Invalid API key or HTTP 401/403/429 errors**
  - Re-enter and save the key in **API Configuration** (`/api-config`), confirm the key is active on the provider portal, and avoid exceeding your tier's requests-per-minute limit (configurable per provider via `Rate Limit (req/min)`).
- **Database errors after changing `DATABASE_URL` or encryption key**
  - Verify the connection string syntax in `.env`. For SQLite, ensure the `instance/` directory is writable. If `EMAILGUARD_MASTER_KEY` changed after keys were saved, re-save API keys in `/api-config` so they re-encrypt under the current key.
- **Upload errors (`413` or unsupported file type)**
  - Email analysis accepts `.eml` and `.msg` files only; general binary/archive analysis belongs in **File Investigation** (`/file`). Files larger than `MAX_UPLOAD_MB` (default `25 MB`) are rejected; adjust `MAX_UPLOAD_MB` in `.env` if needed.

---

## 11. Security Guidelines

- **API Key Protection**: Never hardcode API keys in source code or commit `.env` or `instance/` to version control. Saved keys are encrypted with Fernet and never exposed in browser JavaScript or HTML responses.
- **Safe Handling of Suspicious Emails**: Inspect email source safely through EmailGuard's HTML-escaped **View Raw Email** modal and defanged indicator display (`hxxp://`, `[.]`) rather than opening suspicious emails in a live mail client with remote image loading enabled.
- **Safe Handling of Attachments**: EmailGuard hashes and parses file/ZIP headers statically without extracting archives to disk or executing binaries. Treat raw files in `uploads/` (`*.quarantine`) strictly as inert forensic artifacts inside an isolated analysis environment.
- **Zero Direct URL Probing**: EmailGuard's URL analyzer never opens HTTP connections from the application server to user-submitted suspicious URLs; external inspection uses VirusTotal, URLScan.io, and AlienVault OTX APIs.
- **Data Privacy & Authorized Use**: Uploaded emails may contain PII, credentials, or internal business communications. Restrict network exposure (`FLASK_HOST=127.0.0.1`), enable HTTPS with `SESSION_COOKIE_SECURE=true` behind a reverse proxy in shared environments, and only investigate assets you are authorized to analyze.

---

## 12. FAQ

**Q: Do I need paid API keys to run EmailGuard?**
No. Local `.eml`/`.msg` parsing, header/SPF/DKIM/DMARC inspection, URL structural heuristics, file hashing/magic-byte/ZIP inspection, DNS/WHOIS/SSL checks, IOC Explorer, case management, local AI Insights, and PDF reports all work without external API keys.

**Q: Can EmailGuard run offline?**
Yes for static `.eml`/`.msg`, file, URL structure, local hash correlation, case management, and PDF reports. DNS, WHOIS, SSL/TLS, GeoIP, and Threat Intelligence API lookups require internet connectivity.

**Q: How do I switch from SQLite to PostgreSQL?**
Install a PostgreSQL driver (such as `psycopg2-binary`) in your environment and set `DATABASE_URL=postgresql+psycopg2://user:password@host:5432/emailguard` in `.env`.

**Q: How can I quickly test the email analysis pipeline without finding a malicious email?**
Go to **New Investigation** (`/investigations/new`) and click **Analyze Phishing Sample .eml** or **Analyze Benign Sample .eml** to run the real analyzer against the sample fixtures in `samples/`.

**Q: Why are my API keys shown as `••••••••••••XXXX` in API Configuration?**
EmailGuard intentionally masks stored secrets and never transmits decrypted keys back to the browser. Leave the input blank to keep your existing key when updating rate limits or enabling/disabling a provider.

---

## 13. Disclaimer

EmailGuard is intended strictly for **educational, defensive security operations, and authorized cybersecurity investigations**. Automated heuristics, risk scores, external threat intelligence feeds, and AI-generated insights are decision-support aids and may produce false positives or false negatives. All findings should be independently verified by qualified security professionals before taking containment, blocking, or disciplinary actions. Always ensure you have proper authorization before inspecting emails, domains, IP addresses, URLs, or files belonging to any organization.
