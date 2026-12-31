from collections import deque
from datetime import datetime, timedelta, timezone
import threading
import time

from flask import current_app
import requests

from app.extensions import db
from app.models import APIConfig, ThreatIntelCache
from app.utils.security import decrypt_secret

_RATE_LOCK = threading.Lock()
_REQUEST_TIMESTAMPS: dict[str, deque[float]] = {}


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def get_provider_credentials(provider: str) -> tuple[bool, str, int, dict]:
    """Return (is_ready, decrypted_key, rate_limit_rpm, extra_config)."""
    cfg = APIConfig.query.filter_by(provider=provider).first()
    if not cfg or not cfg.is_enabled:
        return False, "", 4, {}
    key = decrypt_secret(cfg.encrypted_api_key)
    if not key:
        return False, "", cfg.rate_limit_rpm, cfg.extra_config or {}
    return True, key, cfg.rate_limit_rpm, cfg.extra_config or {}


def check_rate_limit(provider: str, max_rpm: int) -> bool:
    """Sliding 60-second window rate limiter per provider."""
    now = time.monotonic()
    with _RATE_LOCK:
        dq = _REQUEST_TIMESTAMPS.setdefault(provider, deque())
        while dq and now - dq[0] > 60.0:
            dq.popleft()
        if len(dq) >= max(1, max_rpm):
            return False
        dq.append(now)
        return True


def get_cached_intel(provider: str, ioc_type: str, ioc_value: str) -> dict | None:
    """Return valid cached response if within TTL."""
    now = _now_utc()
    entry = ThreatIntelCache.query.filter_by(
        provider=provider, ioc_type=ioc_type, ioc_value=ioc_value
    ).first()
    if not entry:
        return None
    expires = entry.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires > now:
        data = dict(entry.response_data or {})
        data["cached"] = True
        return data
    return None


def save_cached_intel(provider: str, ioc_type: str, ioc_value: str, status: str, payload: dict) -> None:
    """Persist threat intelligence result into cache table."""
    ttl_hours = current_app.config.get("THREAT_INTEL_CACHE_TTL_HOURS", 6)
    now = _now_utc()
    expires = now + timedelta(hours=ttl_hours if status in ("ok", "not_found") else 0.15)
    entry = ThreatIntelCache.query.filter_by(
        provider=provider, ioc_type=ioc_type, ioc_value=ioc_value
    ).first()
    if entry:
        entry.status = status
        entry.response_data = payload
        entry.fetched_at = now
        entry.expires_at = expires
    else:
        db.session.add(
            ThreatIntelCache(
                provider=provider,
                ioc_type=ioc_type,
                ioc_value=ioc_value,
                status=status,
                response_data=payload,
                fetched_at=now,
                expires_at=expires,
            )
        )
    db.session.commit()


def make_result(
    provider: str,
    status: str,
    summary: str,
    malicious_count: int = 0,
    total_engines: int = 0,
    reputation: str = "Unavailable",
    details: dict | None = None,
) -> dict:
    """Standardized provider response envelope distinguishing unavailable from clean."""
    return {
        "provider": provider,
        "status": status,  # ok, not_configured, rate_limited, not_found, error, unsupported
        "summary": summary,
        "malicious_count": malicious_count,
        "total_engines": total_engines,
        "reputation": reputation,  # Malicious, Suspicious, Clean, Unavailable
        "details": details or {},
        "timestamp": _now_utc().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "cached": False,
    }


def safe_api_get(url: str, headers: dict | None = None, params: dict | None = None) -> tuple[int, dict | None, str]:
    """Perform bounded HTTP GET request to official intelligence API."""
    timeout = current_app.config.get("HTTP_TIMEOUT_SECONDS", 12)
    try:
        resp = requests.get(url, headers=headers or {}, params=params or {}, timeout=timeout)
        if resp.status_code == 429:
            return 429, None, "API rate limit exceeded (HTTP 429)."
        if resp.status_code in (401, 403):
            return resp.status_code, None, f"Authentication rejected by provider (HTTP {resp.status_code})."
        if resp.status_code == 404:
            return 404, None, "Indicator not found in provider dataset."
        resp.raise_for_status()
        return resp.status_code, resp.json(), ""
    except requests.Timeout:
        return 408, None, "Provider request timed out."
    except requests.RequestException as exc:
        return 500, None, f"Provider request error: {exc}"
    except ValueError:
        return 500, None, "Invalid JSON payload received from provider."
