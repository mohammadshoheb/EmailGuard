from datetime import datetime, timezone

from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Investigation(db.Model):
    """Core SOC investigation record across email, domain, IP, URL, hash, and file workflows."""

    __tablename__ = "investigations"

    id = db.Column(db.Integer, primary_key=True)
    uid = db.Column(db.String(32), unique=True, nullable=False, index=True)
    investigation_type = db.Column(db.String(20), nullable=False, index=True)
    target = db.Column(db.String(512), nullable=False, index=True)
    status = db.Column(db.String(24), nullable=False, default="Open", index=True)
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    risk_level = db.Column(db.String(20), nullable=False, default="Low", index=True)
    threat_category = db.Column(db.String(64), nullable=False, default="Pending")
    verdict_summary = db.Column(db.Text, nullable=False, default="")
    risk_reasons = db.Column(db.JSON, nullable=False, default=list)
    analysis_results = db.Column(db.JSON, nullable=False, default=dict)
    ai_insights = db.Column(db.JSON, nullable=False, default=dict)
    raw_content_preview = db.Column(db.Text, nullable=True)
    file_hash_sha256 = db.Column(db.String(64), nullable=True, index=True)
    file_size_bytes = db.Column(db.Integer, nullable=True)
    analysis_duration_ms = db.Column(db.Integer, nullable=False, default=0)
    analyst_name = db.Column(db.String(100), nullable=False, default="Unassigned Analyst")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    notes = db.relationship(
        "InvestigationNote",
        back_populates="investigation",
        cascade="all, delete-orphan",
        order_by="InvestigationNote.created_at.desc()",
    )
    attachments = db.relationship(
        "AttachmentRecord",
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
    ioc_links = db.relationship(
        "InvestigationIOC",
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
    alerts = db.relationship(
        "Alert",
        back_populates="investigation",
        cascade="all, delete-orphan",
    )

    @property
    def is_malicious_or_high(self) -> bool:
        return self.risk_score >= 60

    def __repr__(self) -> str:
        return f"<Investigation {self.uid} ({self.investigation_type}: {self.risk_level})>"


class InvestigationNote(db.Model):
    """Analyst investigation notes attached to a case."""

    __tablename__ = "investigation_notes"

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(
        db.Integer, db.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author = db.Column(db.String(100), nullable=False, default="Unassigned Analyst")
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    investigation = db.relationship("Investigation", back_populates="notes")


class AttachmentRecord(db.Model):
    """Metadata and static analysis results for email attachments or uploaded files."""

    __tablename__ = "attachment_records"

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(
        db.Integer, db.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    filename = db.Column(db.String(255), nullable=False)
    extension = db.Column(db.String(32), nullable=False, default="")
    mime_type = db.Column(db.String(128), nullable=False, default="application/octet-stream")
    size_bytes = db.Column(db.Integer, nullable=False, default=0)
    sha256 = db.Column(db.String(64), nullable=False, index=True)
    md5 = db.Column(db.String(32), nullable=False, default="")
    sha1 = db.Column(db.String(40), nullable=False, default="")
    is_archive = db.Column(db.Boolean, nullable=False, default=False)
    is_suspicious = db.Column(db.Boolean, nullable=False, default=False)
    risk_notes = db.Column(db.JSON, nullable=False, default=list)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    investigation = db.relationship("Investigation", back_populates="attachments")
