from datetime import datetime, timezone

from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from app.extensions import db
from app.models import AppSetting, IOC, Investigation, ThreatIntelCache
from app.services.bootstrap import get_active_analyst_name, get_app_settings_dict

settings_bp = Blueprint("settings", __name__)


@settings_bp.route("/settings", methods=["GET", "POST"])
def index():
    """SOC Analyst & Platform Settings page."""
    if request.method == "POST":
        entered_name = " ".join((request.form.get("analyst_name") or "").split())[:100]
        if entered_name:
            session.permanent = True
            session["analyst_name"] = entered_name
        else:
            session.pop("analyst_name", None)

        updates = {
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
        active_analyst=get_active_analyst_name(),
        stats=stats,
    )
