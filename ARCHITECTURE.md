# EmailGuard — SOC Email Analysis & Threat Intelligence Architecture

## Overview
EmailGuard is a modular, production-grade Flask + SQLAlchemy Security Operations Center (SOC) platform for investigating suspicious emails, domains, IP addresses, URLs, file hashes, and quarantined file attachments.

## Design Philosophy & Security Principles
1. **Never execute uploaded artifacts**: Uploaded `.eml`, `.msg`, archives, scripts, and binaries are hashed, inspected via pure-Python parsers/magic signatures, and stored non-executably under `uploads/`.
2. **Never visit suspicious URLs directly**: URL intelligence relies on static structural inspection, domain/DNS checks, and external sandbox/reputation providers (VirusTotal, URLScan.io, AlienVault OTX).
3. **No hardcoded fake intelligence or fake statistics**: All dashboard KPIs, charts, alerts, and IOC tables are derived exclusively from live SQLAlchemy database records. Missing API keys yield explicit `"Not Configured"` status messages rather than simulated detections.
4. **Encrypted API Key Storage**: Threat intelligence API keys configured in the UI are encrypted at rest via `cryptography.fernet` in `APIConfig` and never rendered to frontend JavaScript.
5. **PostgreSQL-Compatible Schema**: Uses portable SQLAlchemy 2.x column types (`JSON`, `DateTime`, `String`, `Text`) with SQLite out of the box and clean migration to PostgreSQL via `DATABASE_URL`.

## Modular Layout
```
EmailGuard/
├── app/
│   ├── __init__.py          # Flask app factory, extensions, security headers, blueprints
│   ├── models/              # SQLAlchemy ORM models (Investigation, IOC, Alert, APIConfig, etc.)
│   ├── routes/              # Modular Flask Blueprints per SOC capability
│   ├── analyzers/           # Email, Domain, IP, URL, Hash, File, IOC extraction & Risk Scoring
│   ├── intelligence/        # Official Threat Intel API clients, caching & rate-limit handling
│   ├── services/            # Dashboard metrics, Case lifecycle, AI Insights, PDF Report generation
│   ├── utils/               # Security, Fernet encryption, validators, defanging & formatting
│   ├── templates/           # Jinja2 templates sharing exact dark-navy cyber SOC design system
│   └── static/              # Custom SOC CSS, Chart.js integrations, interactive UX JS
├── samples/                 # Real RFC-5322 sample .eml files for analyst verification
├── uploads/                 # Quarantined uploaded files (gitignored)
├── reports/                 # Generated PDF investigation reports (gitignored)
├── instance/                # SQLite database and Fernet master key (gitignored)
└── tests/                   # Pytest unit & integration suite
```

## Phased Delivery Plan
- **Phase 1**: Repository setup, database schema, Flask application factory, security controls, and exact reference SOC UI implementation across all routes.
- **Phase 2**: Complete Email (`.eml`/`.msg` headers, SPF/DKIM/DMARC, URLs, attachments, IOCs, explainable risk scoring), Domain, IP, URL, Hash, and File analyzers.
- **Phase 3**: Official Threat Intelligence Center integrations (VirusTotal, AbuseIPDB, URLScan.io, AlienVault OTX, GreyNoise, Shodan), IOC Explorer, and evidence-grounded AI Insights.
- **Phase 4**: Full Case Management, SOC PDF Report Generation, security audit, and comprehensive pytest test suite.
