import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


class Config:
    """Base configuration for EmailGuard SOC platform."""

    APP_NAME = "EmailGuard"
    APP_VERSION = "v1.0.0"
    APP_TAGLINE = "Built for a Safer Digital World"
    APP_SUBTITLE = "SOC Email Analysis Platform"

    SECRET_KEY = os.environ.get("SECRET_KEY") or "dev-emailguard-change-in-prod-8f9c2a1e4d7b"
    _raw_db_url = os.environ.get("DATABASE_URL") or f"sqlite:///{BASE_DIR / 'instance' / 'emailguard.db'}"
    if _raw_db_url.startswith("postgres://"):
        _raw_db_url = _raw_db_url.replace("postgres://", "postgresql://", 1)
    SQLALCHEMY_DATABASE_URI = _raw_db_url
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
    }

    # Upload & File Security
    MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", 25))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024
    UPLOAD_FOLDER = str(BASE_DIR / "uploads")
    REPORT_FOLDER = str(BASE_DIR / "reports")
    SAMPLES_FOLDER = str(BASE_DIR / "samples")
    INSTANCE_FOLDER = str(BASE_DIR / "instance")

    ALLOWED_EMAIL_EXTENSIONS = {"eml", "msg"}
    ALLOWED_FILE_EXTENSIONS = {
        "eml", "msg", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
        "txt", "csv", "html", "htm", "xml", "json", "zip", "rar", "7z",
        "tar", "gz", "tgz", "iso", "img", "exe", "dll", "js", "vbs",
        "ps1", "bat", "cmd", "sh", "py", "jar", "apk", "bin", "dat",
    }

    # Session & CSRF Security
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=12)

    # Threat Intel Defaults (never exposed to frontend JS)
    THREAT_INTEL_CACHE_TTL_HOURS = int(os.environ.get("THREAT_INTEL_CACHE_TTL_HOURS", 6))
    HTTP_TIMEOUT_SECONDS = int(os.environ.get("HTTP_TIMEOUT_SECONDS", 12))

    # Default Analyst Profile (empty by default so users enter their own name)
    DEFAULT_ANALYST_NAME = os.environ.get("ANALYST_NAME", "")
    SOC_ENVIRONMENT = os.environ.get("SOC_ENVIRONMENT", "Production SOC")


class TestingConfig(Config):
    """Configuration for automated test suite."""

    TESTING = True
    WTF_CSRF_ENABLED = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
