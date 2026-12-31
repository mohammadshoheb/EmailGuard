from datetime import datetime, timezone

from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class IOC(db.Model):
    """Normalized Indicator of Compromise correlated across investigations."""

    __tablename__ = "iocs"
    __table_args__ = (db.UniqueConstraint("ioc_type", "value", name="uq_ioc_type_value"),)

    id = db.Column(db.Integer, primary_key=True)
    ioc_type = db.Column(db.String(20), nullable=False, index=True)  # ip, domain, url, hash, email
    value = db.Column(db.String(1024), nullable=False, index=True)
    reputation = db.Column(db.String(24), nullable=False, default="Unknown", index=True)  # Malicious, Suspicious, Clean, Unknown
    confidence = db.Column(db.Integer, nullable=False, default=0)
    detection_count = db.Column(db.Integer, nullable=False, default=0)
    total_engines = db.Column(db.Integer, nullable=False, default=0)
    source_summary = db.Column(db.String(255), nullable=False, default="Not Checked")
    intel_data = db.Column(db.JSON, nullable=False, default=dict)
    first_seen = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    last_checked_at = db.Column(db.DateTime(timezone=True), nullable=True)

    investigation_links = db.relationship(
        "InvestigationIOC",
        back_populates="ioc",
        cascade="all, delete-orphan",
    )


class InvestigationIOC(db.Model):
    """Many-to-many link between investigations and extracted IOCs with contextual role."""

    __tablename__ = "investigation_iocs"

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(
        db.Integer, db.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ioc_id = db.Column(db.Integer, db.ForeignKey("iocs.id", ondelete="CASCADE"), nullable=False, index=True)
    context = db.Column(db.String(120), nullable=False, default="Extracted Indicator")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    investigation = db.relationship("Investigation", back_populates="ioc_links")
    ioc = db.relationship("IOC", back_populates="investigation_links")


class ThreatIntelCache(db.Model):
    """Short-lived server-side cache for external threat intelligence responses."""

    __tablename__ = "threat_intel_cache"
    __table_args__ = (
        db.UniqueConstraint("provider", "ioc_type", "ioc_value", name="uq_cache_provider_ioc"),
    )

    id = db.Column(db.Integer, primary_key=True)
    provider = db.Column(db.String(40), nullable=False, index=True)
    ioc_type = db.Column(db.String(20), nullable=False, index=True)
    ioc_value = db.Column(db.String(1024), nullable=False, index=True)
    status = db.Column(db.String(32), nullable=False, default="ok")
    response_data = db.Column(db.JSON, nullable=False, default=dict)
    fetched_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
