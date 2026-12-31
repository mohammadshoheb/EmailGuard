from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, url_for
from sqlalchemy import or_

from app.extensions import db
from app.models import Investigation, InvestigationNote
from app.services.bootstrap import get_app_settings_dict

investigations_bp = Blueprint("investigations", __name__)

VALID_STATUSES = ("Open", "In Progress", "Closed", "False Positive")


@investigations_bp.route("/investigations")
def history():
    """Investigation History & Case Management list."""
    q = (request.args.get("q") or "").strip()
    inv_type = (request.args.get("type") or "").strip()
    status = (request.args.get("status") or "").strip()
    risk = (request.args.get("risk") or "").strip()

    query = Investigation.query
    if q:
        pat = f"%{q}%"
        query = query.filter(
            or_(
                Investigation.uid.ilike(pat),
                Investigation.target.ilike(pat),
                Investigation.threat_category.ilike(pat),
            )
        )
    if inv_type:
        query = query.filter(Investigation.investigation_type == inv_type)
    if status:
        query = query.filter(Investigation.status == status)
    if risk:
        query = query.filter(Investigation.risk_level == risk)

    items = query.order_by(Investigation.created_at.desc()).limit(100).all()
    return render_template(
        "investigations/history.html",
        active_page="history",
        investigations=items,
        filters={"q": q, "type": inv_type, "status": status, "risk": risk},
        valid_statuses=VALID_STATUSES,
    )


@investigations_bp.route("/investigations/new", methods=["GET", "POST"])
def new_investigation():
    """Email analysis upload workspace (.eml / .msg)."""
    if request.method == "POST":
        try:
            from app.services.investigation_service import process_email_upload
        except ImportError:
            flash(
                "Email analysis engine is scheduled for Phase 2. Phase 1 UI and database foundation are active.",
                "info",
            )
            return redirect(url_for("investigations.new_investigation"))

        uploaded = request.files.get("email_file")
        use_sample = request.form.get("sample_name", "").strip()
        try:
            inv = process_email_upload(uploaded_file=uploaded, sample_name=use_sample)
            flash(f"Investigation {inv.uid} completed ({inv.risk_level} Risk: {inv.risk_score}/100).", "success")
            return redirect(url_for("investigations.detail", uid=inv.uid))
        except ValueError as exc:
            flash(str(exc), "danger")
            return redirect(url_for("investigations.new_investigation"))

    recent_emails = (
        Investigation.query.filter_by(investigation_type="email")
        .order_by(Investigation.created_at.desc())
        .limit(5)
        .all()
    )
    return render_template(
        "investigations/new.html",
        active_page="new_investigation",
        recent_emails=recent_emails,
    )


@investigations_bp.route("/investigations/<uid>")
def detail(uid: str):
    """Exact SOC Reference UI Investigation Detail view."""
    inv = Investigation.query.filter_by(uid=uid).first()
    if not inv:
        abort(404)
    return render_template(
        "investigations/detail.html",
        active_page="history" if inv.investigation_type != "email" else "new_investigation",
        inv=inv,
        valid_statuses=VALID_STATUSES,
    )


@investigations_bp.route("/investigations/<uid>/status", methods=["POST"])
def update_status(uid: str):
    """Update investigation case workflow status."""
    inv = Investigation.query.filter_by(uid=uid).first()
    if not inv:
        abort(404)
    new_status = (request.form.get("status") or "").strip()
    if new_status not in VALID_STATUSES:
        flash("Invalid investigation status selected.", "danger")
        return redirect(url_for("investigations.detail", uid=uid))

    inv.status = new_status
    db.session.commit()
    flash(f"Case {inv.uid} status updated to {new_status}.", "success")
    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return jsonify({"ok": True, "status": new_status})
    return redirect(url_for("investigations.detail", uid=uid))


@investigations_bp.route("/investigations/<uid>/notes", methods=["POST"])
def add_note(uid: str):
    """Append an analyst note to an investigation case."""
    inv = Investigation.query.filter_by(uid=uid).first()
    if not inv:
        abort(404)
    content = (request.form.get("content") or "").strip()
    if not content:
        flash("Note content cannot be empty.", "warning")
        return redirect(url_for("investigations.detail", uid=uid))

    settings = get_app_settings_dict()
    author = settings.get("analyst_name", "Shoheb")
    note = InvestigationNote(investigation_id=inv.id, author=author, content=content)
    db.session.add(note)
    db.session.commit()
    flash("Analyst note saved to case.", "success")
    return redirect(url_for("investigations.detail", uid=uid))
