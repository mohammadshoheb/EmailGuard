import pytest

from app import create_app
from app.extensions import db as _db
from config import TestingConfig


@pytest.fixture
def app(tmp_path):
    """Create isolated Flask application with temporary instance/upload/report directories."""
    class LocalTestConfig(TestingConfig):
        INSTANCE_FOLDER = str(tmp_path / "instance")
        UPLOAD_FOLDER = str(tmp_path / "uploads")
        REPORT_FOLDER = str(tmp_path / "reports")

    flask_app = create_app(LocalTestConfig)
    yield flask_app
    with flask_app.app_context():
        _db.session.remove()
        _db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()
