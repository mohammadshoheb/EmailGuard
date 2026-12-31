from pathlib import Path

from flask import Flask, render_template
from werkzeug.middleware.proxy_fix import ProxyFix

from config import Config
from app.extensions import csrf, db
from app.utils.formatting import format_bytes, format_duration_ms, format_timestamp, risk_theme_class
from app.utils.security import defang_indicator


def create_app(config_class: type[Config] = Config) -> Flask:
    """Application factory for EmailGuard SOC platform."""
    flask_app = Flask(
        __name__,
        instance_path=str(Path(config_class.INSTANCE_FOLDER)),
        instance_relative_config=True,
    )
    flask_app.config.from_object(config_class)
    flask_app.wsgi_app = ProxyFix(flask_app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

    # Ensure required runtime directories exist
    for folder_key in ("INSTANCE_FOLDER", "UPLOAD_FOLDER", "REPORT_FOLDER", "SAMPLES_FOLDER"):
        Path(flask_app.config[folder_key]).mkdir(parents=True, exist_ok=True)

    # Initialize Flask extensions
    db.init_app(flask_app)
    csrf.init_app(flask_app)

    # Register Jinja template helpers & filters
    flask_app.jinja_env.filters["format_bytes"] = format_bytes
    flask_app.jinja_env.filters["format_duration"] = format_duration_ms
    flask_app.jinja_env.filters["format_dt"] = format_timestamp
    flask_app.jinja_env.filters["risk_theme"] = risk_theme_class
    flask_app.jinja_env.filters["defang"] = defang_indicator

    # Register Blueprints
    from app.routes.main import main_bp
    from app.routes.investigations import investigations_bp
    from app.routes.analyzers_routes import analyzers_bp
    from app.routes.ioc import ioc_bp
    from app.routes.intelligence import intel_bp
    from app.routes.reports import reports_bp
    from app.routes.settings import settings_bp

    flask_app.register_blueprint(main_bp)
    flask_app.register_blueprint(investigations_bp)
    flask_app.register_blueprint(analyzers_bp)
    flask_app.register_blueprint(ioc_bp)
    flask_app.register_blueprint(intel_bp)
    flask_app.register_blueprint(reports_bp)
    flask_app.register_blueprint(settings_bp)

    # Create database tables & seed default config metadata
    with flask_app.app_context():
        from app import models  # noqa: F401
        from app.services.bootstrap import ensure_default_records

        db.create_all()
        ensure_default_records()

    @flask_app.context_processor
    def inject_global_soc_context():
        """Inject shared SOC navigation metrics, unread alerts, and profile into every template."""
        from app.models import Alert
        from app.services.bootstrap import get_active_analyst_name, get_app_settings_dict
        from app.services.dashboard_service import get_top_kpi_metrics

        unread_alerts = (
            Alert.query.filter_by(is_read=False).order_by(Alert.created_at.desc()).limit(6).all()
        )
        unread_count = Alert.query.filter_by(is_read=False).count()
        settings = get_app_settings_dict()
        active_analyst = get_active_analyst_name()
        return {
            "app_name": flask_app.config["APP_NAME"],
            "app_version": flask_app.config["APP_VERSION"],
            "app_subtitle": flask_app.config["APP_SUBTITLE"],
            "app_tagline": flask_app.config["APP_TAGLINE"],
            "analyst_name": active_analyst,
            "analyst_configured": bool(active_analyst),
            "soc_environment": settings.get("soc_environment", flask_app.config["SOC_ENVIRONMENT"]),
            "defang_display": settings.get("defang_display", "true") == "true",
            "unread_alerts": unread_alerts,
            "unread_alert_count": unread_count,
            "global_kpis": get_top_kpi_metrics(),
        }

    @flask_app.after_request
    def apply_security_headers(response):
        """Attach defensive security headers to every HTTP response."""
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "img-src 'self' data:; "
            "connect-src 'self';",
        )
        return response

    @flask_app.errorhandler(404)
    def not_found(error):
        return render_template("errors/404.html", active_page=""), 404

    @flask_app.errorhandler(413)
    def file_too_large(error):
        return render_template("errors/413.html", active_page="", max_mb=flask_app.config["MAX_UPLOAD_MB"]), 413

    @flask_app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        return render_template("errors/500.html", active_page=""), 500

    return flask_app
