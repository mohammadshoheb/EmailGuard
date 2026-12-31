from datetime import datetime, timezone

from flask import Blueprint, flash, redirect, render_template, request, url_for

from app.extensions import db
from app.intelligence.coordinator import enrich_indicator
from app.models import APIConfig, ThreatIntelCache
from app.utils.security import decrypt_secret, encrypt_secret, mask_secret
from app.utils.validators import identify_hash, validate_domain, validate_ip, validate_url

intel_bp = Blueprint("intelligence", __name__)


@intel_bp.route("/threat-intelligence", methods=["GET", "POST"])
def center():
    """Threat Intelligence Center showing provider readiness, live lookup console, and cache records."""
    lookup_bundle = None
    lookup_target = ""
    lookup_type = "ip"

    if request.method == "POST":
        lookup_type = (request.form.get("ioc_type") or "ip").strip().lower()
        raw_val = (request.form.get("ioc_value") or "").strip()

        valid = False
        normalized = raw_val
        if lookup_type == "ip":
            valid, normalized, _ = validate_ip(raw_val)
        elif lookup_type == "domain":
            valid, normalized = validate_domain(raw_val)
        elif lookup_type == "url":
            valid, normalized = validate_url(raw_val)
        elif lookup_type == "hash":
            valid, normalized, _ = identify_hash(raw_val)

        if not valid:
            flash(f"Invalid {lookup_type.upper()} indicator provided.", "danger")
        else:
            lookup_target = normalized
            lookup_bundle = enrich_indicator(lookup_type, normalized)

    providers = APIConfig.query.order_by(APIConfig.id.asc()).all()
    provider_cards = []
    for p in providers:
        has_key = bool(decrypt_secret(p.encrypted_api_key))
        provider_cards.append(
            {
                "provider": p.provider,
                "display_name": p.display_name,
                "description": p.description,
                "configured": has_key,
                "is_enabled": p.is_enabled,
                "rate_limit_rpm": p.rate_limit_rpm,
                "last_status": p.last_status,
                "last_tested_at": p.last_tested_at,
            }
        )
    recent_cache = ThreatIntelCache.query.order_by(ThreatIntelCache.fetched_at.desc()).limit(15).all()
    return render_template(
        "intelligence/center.html",
        active_page="threat_intel",
        providers=provider_cards,
        recent_cache=recent_cache,
        lookup_bundle=lookup_bundle,
        lookup_target=lookup_target,
        lookup_type=lookup_type,
    )


@intel_bp.route("/api-config", methods=["GET", "POST"])
def api_config():
    """Secure server-side API key configuration (never sends raw keys to frontend)."""
    if request.method == "POST":
        provider_name = (request.form.get("provider") or "").strip()
        action = (request.form.get("action") or "save").strip()
        record = APIConfig.query.filter_by(provider=provider_name).first()
        if not record:
            flash("Unknown provider specified.", "danger")
            return redirect(url_for("intelligence.api_config"))

        if action == "clear":
            record.encrypted_api_key = ""
            record.last_status = "Not Configured"
            record.updated_at = datetime.now(timezone.utc)
            db.session.commit()
            flash(f"Cleared API key for {record.display_name}.", "info")
            return redirect(url_for("intelligence.api_config"))

        new_key = (request.form.get("api_key") or "").strip()
        is_enabled = request.form.get("is_enabled") == "on"
        rpm_raw = request.form.get("rate_limit_rpm", str(record.rate_limit_rpm))
        try:
            rpm = max(1, min(1000, int(rpm_raw)))
        except ValueError:
            rpm = record.rate_limit_rpm

        record.is_enabled = is_enabled
        record.rate_limit_rpm = rpm
        if new_key:
            record.encrypted_api_key = encrypt_secret(new_key)
            record.last_status = "Configured (Saved)"

        if provider_name == "ai_provider":
            extra = dict(record.extra_config or {})
            extra["base_url"] = (request.form.get("base_url") or "").strip()
            extra["model"] = (request.form.get("model") or "").strip()
            record.extra_config = extra

        record.updated_at = datetime.now(timezone.utc)
        db.session.commit()
        flash(f"Updated configuration for {record.display_name}.", "success")
        return redirect(url_for("intelligence.api_config"))

    providers = APIConfig.query.order_by(APIConfig.id.asc()).all()
    items = []
    for p in providers:
        raw_secret = decrypt_secret(p.encrypted_api_key)
        items.append(
            {
                "provider": p.provider,
                "display_name": p.display_name,
                "description": p.description,
                "configured": bool(raw_secret),
                "masked_key": mask_secret(raw_secret),
                "is_enabled": p.is_enabled,
                "rate_limit_rpm": p.rate_limit_rpm,
                "last_status": p.last_status,
                "extra_config": p.extra_config or {},
            }
        )
    return render_template("intelligence/api_config.html", active_page="api_config", providers=items)
