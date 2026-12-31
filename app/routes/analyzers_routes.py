from flask import Blueprint, flash, redirect, render_template, request, url_for

from app.models import Investigation
from app.utils.validators import identify_hash, validate_domain, validate_ip, validate_url

analyzers_bp = Blueprint("analyzers", __name__)


def _recent_by_type(inv_type: str, limit: int = 8):
    return (
        Investigation.query.filter_by(investigation_type=inv_type)
        .order_by(Investigation.created_at.desc())
        .limit(limit)
        .all()
    )


@analyzers_bp.route("/domain", methods=["GET", "POST"])
def domain_investigation():
    """Dedicated Domain Investigation page."""
    if request.method == "POST":
        raw = request.form.get("domain", "")
        valid, normalized = validate_domain(raw)
        if not valid:
            flash("Please enter a valid domain name (e.g. example.com).", "danger")
            return redirect(url_for("analyzers.domain_investigation"))
        try:
            from app.services.investigation_service import run_domain_investigation
        except ImportError:
            flash(
                f"Domain input '{normalized}' validated. Domain analyzer module activates in Phase 2.",
                "info",
            )
            return redirect(url_for("analyzers.domain_investigation"))
        inv = run_domain_investigation(normalized)
        return redirect(url_for("investigations.detail", uid=inv.uid))

    return render_template(
        "tools/domain.html",
        active_page="domain",
        recent=_recent_by_type("domain"),
    )


@analyzers_bp.route("/ip", methods=["GET", "POST"])
def ip_investigation():
    """Dedicated IPv4 / IPv6 Investigation page."""
    if request.method == "POST":
        raw = request.form.get("ip_address", "")
        valid, normalized, version = validate_ip(raw)
        if not valid:
            flash("Please enter a valid IPv4 or IPv6 address.", "danger")
            return redirect(url_for("analyzers.ip_investigation"))
        try:
            from app.services.investigation_service import run_ip_investigation
        except ImportError:
            flash(
                f"{version} address '{normalized}' validated. IP analyzer module activates in Phase 2.",
                "info",
            )
            return redirect(url_for("analyzers.ip_investigation"))
        inv = run_ip_investigation(normalized)
        return redirect(url_for("investigations.detail", uid=inv.uid))

    return render_template(
        "tools/ip.html",
        active_page="ip",
        recent=_recent_by_type("ip"),
    )


@analyzers_bp.route("/url", methods=["GET", "POST"])
def url_investigation():
    """Dedicated URL Analysis page (never visits URLs directly)."""
    if request.method == "POST":
        raw = request.form.get("target_url", "")
        valid, normalized = validate_url(raw)
        if not valid:
            flash("Please enter a valid http:// or https:// URL.", "danger")
            return redirect(url_for("analyzers.url_investigation"))
        try:
            from app.services.investigation_service import run_url_investigation
        except ImportError:
            flash(
                "URL validated safely. URL analyzer & external sandbox lookup activate in Phase 2.",
                "info",
            )
            return redirect(url_for("analyzers.url_investigation"))
        inv = run_url_investigation(normalized)
        return redirect(url_for("investigations.detail", uid=inv.uid))

    return render_template(
        "tools/url.html",
        active_page="url",
        recent=_recent_by_type("url"),
    )


@analyzers_bp.route("/hash", methods=["GET", "POST"])
def hash_investigation():
    """Dedicated MD5 / SHA1 / SHA256 Hash Investigation page."""
    if request.method == "POST":
        raw = request.form.get("file_hash", "")
        valid, normalized, hash_type = identify_hash(raw)
        if not valid:
            flash("Please enter a valid MD5 (32), SHA1 (40), or SHA256 (64) hex hash.", "danger")
            return redirect(url_for("analyzers.hash_investigation"))
        try:
            from app.services.investigation_service import run_hash_investigation
        except ImportError:
            flash(
                f"{hash_type} hash validated. Hash intelligence lookup activates in Phase 2.",
                "info",
            )
            return redirect(url_for("analyzers.hash_investigation"))
        inv = run_hash_investigation(normalized, hash_type)
        return redirect(url_for("investigations.detail", uid=inv.uid))

    return render_template(
        "tools/hash.html",
        active_page="hash",
        recent=_recent_by_type("hash"),
    )


@analyzers_bp.route("/file", methods=["GET", "POST"])
def file_investigation():
    """Dedicated Safe File Investigation page (never executes uploaded files)."""
    if request.method == "POST":
        uploaded = request.files.get("sample_file")
        if not uploaded or not uploaded.filename:
            flash("Please select a file to quarantine and inspect.", "danger")
            return redirect(url_for("analyzers.file_investigation"))
        try:
            from app.services.investigation_service import run_file_investigation
        except ImportError:
            flash("Static file inspection engine activates in Phase 2.", "info")
            return redirect(url_for("analyzers.file_investigation"))
        try:
            inv = run_file_investigation(uploaded)
            return redirect(url_for("investigations.detail", uid=inv.uid))
        except ValueError as exc:
            flash(str(exc), "danger")
            return redirect(url_for("analyzers.file_investigation"))

    return render_template(
        "tools/file.html",
        active_page="file",
        recent=_recent_by_type("file"),
    )
