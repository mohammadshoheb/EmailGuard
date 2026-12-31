from datetime import datetime, timezone

from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class APIConfig(db.Model):
    """Server-side encrypted configuration for external threat intelligence & AI providers."""

    __tablename__ = "api_configs"

    id = db.Column(db.Integer, primary_key=True)
    provider = db.Column(db.String(40), unique=True, nullable=False, index=True)
    display_name = db.Column(db.String(80), nullable=False)
    description = db.Column(db.String(255), nullable=False, default="")
    encrypted_api_key = db.Column(db.Text, nullable=False, default="")
    extra_config = db.Column(db.JSON, nullable=False, default=dict)
    is_enabled = db.Column(db.Boolean, nullable=False, default=True)
    rate_limit_rpm = db.Column(db.Integer, nullable=False, default=4)
    last_status = db.Column(db.String(64), nullable=False, default="Not Configured")
    last_tested_at = db.Column(db.DateTime(timezone=True), nullable=True)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class AppSetting(db.Model):
    """General SOC application settings persisted in database."""

    __tablename__ = "app_settings"

    key = db.Column(db.String(80), primary_key=True)
    value = db.Column(db.Text, nullable=False, default="")
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)
