from datetime import datetime, timezone
import os

from flask import current_app, has_request_context, session
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import APIConfig, AppSetting
from app.utils.security import encrypt_secret

DEFAULT_PROVIDERS = [
    {
        "provider": "virustotal",
        "display_name": "VirusTotal API v3",
        "description": "File hash, URL, domain, and IP multi-engine malware & phishing intelligence.",
        "env_var": "VIRUSTOTAL_API_KEY",
        "rate_limit_rpm": 4,
    },
    {
        "provider": "abuseipdb",
        "display_name": "AbuseIPDB API v2",
        "description": "IP abuse confidence scoring, ISP, ASN, and community abuse reports.",
        "env_var": "ABUSEIPDB_API_KEY",
        "rate_limit_rpm": 60,
    },
    {
        "provider": "urlscan",
        "display_name": "URLScan.io API",
        "description": "Safe external URL sandboxing, DOM/redirect capture, and verdict search.",
        "env_var": "URLSCAN_API_KEY",
        "rate_limit_rpm": 30,
    },
    {
        "provider": "alienvault_otx",
        "display_name": "AlienVault OTX",
        "description": "Open Threat Exchange pulse correlations for domains, IPs, URLs, and hashes.",
        "env_var": "ALIENVAULT_OTX_API_KEY",
        "rate_limit_rpm": 60,
    },
    {
        "provider": "greynoise",
        "display_name": "GreyNoise Community / API",
        "description": "Internet background scanner noise vs targeted threat classification.",
        "env_var": "GREYNOISE_API_KEY",
        "rate_limit_rpm": 30,
    },
    {
        "provider": "shodan",
        "display_name": "Shodan API",
        "description": "Optional exposed ports, banners, hostnames, and service telemetry.",
        "env_var": "SHODAN_API_KEY",
        "rate_limit_rpm": 60,
    },
    {
        "provider": "ai_provider",
        "display_name": "AI Insights LLM (Optional)",
        "description": "Optional OpenAI-compatible endpoint for narrative SOC explanation enhancement.",
        "env_var": "AI_API_KEY",
        "rate_limit_rpm": 30,
    },
]


def ensure_default_records() -> None:
    """Seed non-secret configuration metadata records if missing."""
    changed = False
    for item in DEFAULT_PROVIDERS:
        existing = APIConfig.query.filter_by(provider=item["provider"]).first()
        if not existing:
            env_secret = os.environ.get(item["env_var"], "").strip()
            encrypted = encrypt_secret(env_secret) if env_secret else ""
            status = "Configured (Env)" if env_secret else "Not Configured"
            extra = {}
            if item["provider"] == "ai_provider":
                extra = {
                    "base_url": os.environ.get("AI_API_BASE_URL", "").strip(),
                    "model": os.environ.get("AI_MODEL", "").strip(),
                }
            db.session.add(
                APIConfig(
                    provider=item["provider"],
                    display_name=item["display_name"],
                    description=item["description"],
                    encrypted_api_key=encrypted,
                    extra_config=extra,
                    is_enabled=True,
                    rate_limit_rpm=item["rate_limit_rpm"],
                    last_status=status,
                )
            )
            changed = True

    env_default_analyst = (current_app.config.get("DEFAULT_ANALYST_NAME") or "").strip()
    default_settings = {
        "analyst_name": env_default_analyst,
        "soc_environment": current_app.config.get("SOC_ENVIRONMENT", "Production SOC"),
        "auto_enrich_iocs": "true",
        "defang_display": "true",
        "retention_days": "90",
        "last_heartbeat": datetime.now(timezone.utc).isoformat(),
    }
    for key, val in default_settings.items():
        existing_row = AppSetting.query.filter_by(key=key).first()
        if not existing_row:
            db.session.add(AppSetting(key=key, value=val))
            changed = True
        elif key == "analyst_name" and existing_row.value == "Shoheb" and env_default_analyst != "Shoheb":
            existing_row.value = env_default_analyst
            changed = True

    if changed:
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()


def get_app_settings_dict() -> dict[str, str]:
    """Return all application settings as a dictionary."""
    rows = AppSetting.query.all()
    return {row.key: row.value for row in rows}


def get_active_analyst_name(default_fallback: str = "") -> str:
    """Return the active SOC analyst name for the current session (or optional env fallback)."""
    if has_request_context():
        sess_name = (session.get("analyst_name") or "").strip()
        if sess_name:
            return sess_name
    env_name = (current_app.config.get("DEFAULT_ANALYST_NAME") or "").strip()
    if env_name:
        return env_name
    return default_fallback
