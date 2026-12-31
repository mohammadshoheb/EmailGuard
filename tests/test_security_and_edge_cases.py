from types import SimpleNamespace
from unittest.mock import patch

from app import create_app
from app.analyzers.email_analyzer import analyze_email_bytes
from app.utils.security import quarantine_filename
from config import TestingConfig


def test_csrf_protection_enforced_when_enabled(tmp_path):
    class CsrfTestConfig(TestingConfig):
        WTF_CSRF_ENABLED = True
        INSTANCE_FOLDER = str(tmp_path / "instance")
        UPLOAD_FOLDER = str(tmp_path / "uploads")
        REPORT_FOLDER = str(tmp_path / "reports")

    flask_app = create_app(CsrfTestConfig)
    client = flask_app.test_client()

    # POST without CSRF token must return 400
    resp = client.post("/domain", data={"domain": "example.com"})
    assert resp.status_code == 400


def test_quarantine_filename_neutralizes_path_traversal():
    clean, stored = quarantine_filename("../../../../Windows/System32/cmd.exe")
    assert "/" not in clean and "\\" not in clean
    assert "/" not in stored and "\\" not in stored
    assert stored.endswith(".quarantine")


def test_msg_email_parser_handles_outlook_structure():
    fake_msg = SimpleNamespace(
        header={
            "From": "alerts@vendor-support.xyz",
            "To": "analyst@company.com",
            "Return-Path": "<bounce@other-relay.top>",
            "Authentication-Results": "mx.company.com; spf=fail; dkim=fail; dmarc=fail",
            "Received": ["from evil.relay.top (198.51.100.42) by mx.company.com"],
        },
        sender="alerts@vendor-support.xyz",
        to="analyst@company.com",
        cc="",
        subject="Action Required: Password Reset",
        messageId="<123@other-relay.top>",
        date="2026-12-30",
        body="Please confirm at http://198.51.100.42/login",
        htmlBody=b"",
        attachments=[SimpleNamespace(longFilename="reset.hta", shortFilename="reset.hta", data=b"<hta>")],
        close=lambda: None,
    )
    with patch("app.analyzers.email_analyzer.extract_msg.Message", return_value=fake_msg):
        res = analyze_email_bytes("suspicious.msg", b"dummy-ole-bytes")
        assert res["header_analysis"]["spf"] == "Fail"
        assert res["header_analysis"]["domain_mismatch"] is True
        assert res["url_analysis"]["suspicious_count"] == 1
        assert len(res["attachments"]) == 1
        assert res["attachments"][0]["is_suspicious"] is True


def test_invalid_inputs_rejected_safely(client):
    r_dom = client.post("/domain", data={"domain": "https://not-a-domain/path"}, follow_redirects=True)
    assert "valid domain name" in r_dom.get_data(as_text=True)

    r_ip = client.post("/ip", data={"ip_address": "999.888.1.1"}, follow_redirects=True)
    assert "valid IPv4 or IPv6" in r_ip.get_data(as_text=True)

    r_hash = client.post("/hash", data={"file_hash": "short"}, follow_redirects=True)
    assert "valid MD5" in r_hash.get_data(as_text=True)

    r_ti = client.post("/threat-intelligence", data={"ioc_type": "ip", "ioc_value": "8.8.8.8"}, follow_redirects=True)
    assert r_ti.status_code == 200
    assert "Not Configured" in r_ti.get_data(as_text=True)
