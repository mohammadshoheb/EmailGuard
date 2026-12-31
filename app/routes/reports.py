from flask import Blueprint, abort, flash, redirect, render_template, send_file, url_for

from app.models import Investigation

reports_bp = Blueprint("reports", __name__)


@reports_bp.route("/reports")
def index():
    """SOC PDF Report generation hub."""
    investigations = Investigation.query.order_by(Investigation.created_at.desc()).limit(50).all()
    return render_template(
        "reports/index.html",
        active_page="reports",
        investigations=investigations,
    )


@reports_bp.route("/reports/<uid>/download")
def download(uid: str):
    """Generate and serve a SOC PDF report for an investigation."""
    inv = Investigation.query.filter_by(uid=uid).first()
    if not inv:
        abort(404)
    try:
        from app.services.report_service import generate_investigation_pdf
    except ImportError:
        flash("PDF report generator service activates in Phase 4.", "info")
        return redirect(url_for("reports.index"))

    pdf_path = generate_investigation_pdf(inv)
    return send_file(
        pdf_path,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"EmailGuard_Report_{inv.uid}.pdf",
    )
