from datetime import datetime, timezone

from flask import Blueprint, flash, redirect, render_template, request, url_for

from app.extensions import db
from app.models import AppSetting, IOC, Investigation, ThreatIntelCache
from app.services.bootstrap import get_app_settings_dict

settings_bp = Blueprint("settings", __name__)


@settings_bp.route("/settings", methods=["GET", "POST"])
def index():
    """SOC Analyst & Platform Settings page."""
    if request.method == "POST":
        updates = {
            "analyst_name": (request.form.get("analyst_name") or "Shoheb").strip()[:100],
            "soc_environment": (request.form.get("soc_environment") or "Production SOC").strip()[:100],
            "auto_enrich_iocs": "true" if request.form.get("auto_enrich_iocs") == "on" else "false",
            "defang_display": "true" if request.form.get("defang_display") == "on" else "false",
            "retention_days": str(max(7, min(3650, int(request.form.get("retention_days") or 90)))),
        }
        for key, value in updates.items():
            row = db.session.get(AppSetting, key)
            if row:
                row.value = value
                row.updated_at = datetime.now(timezone.utc)
            else:
                db.session.add(AppSetting(key=key, value=value))
        db.session.commit()
        flash("SOC settings saved successfully.", "success")
        return redirect(url_for("settings.index"))

    settings = get_app_settings_dict()
    stats = {
        "investigations": Investigation.query.count(),
        "iocs": IOC.query.count(),
        "cache_entries": ThreatIntelCache.query.count(),
    }
    return render_template(
        "settings/index.html",
        active_page="settings",
        settings=settings,
        stats=stats,
    )
