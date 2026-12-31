from flask import Blueprint, jsonify, redirect, render_template, request, url_for
from sqlalchemy import or_, text

from app.extensions import db
from app.models import Alert, IOC, Investigation
from app.services.dashboard_service import get_dashboard_data

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def dashboard():
    """Main SOC Dashboard populated strictly from live database records."""
    data = get_dashboard_data()
    return render_template("dashboard.html", active_page="dashboard", data=data)


@main_bp.route("/search")
def global_search():
    """Search across investigations and extracted IOCs."""
    query = (request.args.get("q") or "").strip()
    investigations = []
    iocs = []
    if query:
        like_pat = f"%{query}%"
        investigations = (
            Investigation.query.filter(
                or_(
                    Investigation.uid.ilike(like_pat),
                    Investigation.target.ilike(like_pat),
                    Investigation.threat_category.ilike(like_pat),
                    Investigation.verdict_summary.ilike(like_pat),
                )
            )
            .order_by(Investigation.created_at.desc())
            .limit(25)
            .all()
        )
        iocs = (
            IOC.query.filter(
                or_(
                    IOC.value.ilike(like_pat),
                    IOC.ioc_type.ilike(like_pat),
                    IOC.reputation.ilike(like_pat),
                )
            )
            .order_by(IOC.last_seen.desc())
            .limit(25)
            .all()
        )
    return render_template(
        "search.html",
        active_page="dashboard",
        query=query,
        investigations=investigations,
        iocs=iocs,
    )


@main_bp.route("/alerts/<int:alert_id>/read", methods=["POST"])
def mark_alert_read(alert_id: int):
    """Mark a single alert notification as read."""
    alert = db.session.get(Alert, alert_id)
    if alert:
        alert.is_read = True
        db.session.commit()
    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return jsonify({"ok": True})
    return redirect(request.referrer or url_for("main.dashboard"))


@main_bp.route("/alerts/read-all", methods=["POST"])
def mark_all_alerts_read():
    """Mark all unread alerts as read."""
    Alert.query.filter_by(is_read=False).update({"is_read": True})
    db.session.commit()
    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return jsonify({"ok": True})
    return redirect(request.referrer or url_for("main.dashboard"))


@main_bp.route("/health")
def health():
    """Health check endpoint verifying SQLAlchemy database connectivity."""
    db.session.execute(text("SELECT 1"))
    return jsonify({"status": "ok", "service": "EmailGuard"})
