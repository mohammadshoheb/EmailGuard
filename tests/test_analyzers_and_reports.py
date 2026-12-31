import io
import zipfile
from unittest.mock import patch

from app.analyzers.email_analyzer import analyze_email_bytes
from app.analyzers.file_analyzer import analyze_file_bytes
from app.analyzers.ioc_extractor import extract_iocs_from_text
from app.analyzers.url_analyzer import analyze_url_static
from app.models import Alert, IOC, Investigation
from app.services.investigation_service import (
    run_domain_investigation,
    run_hash_investigation,
    run_ip_investigation,
    run_url_investigation,
)


def test_ioc_extractor_and_url_static_analysis():
    text = (
        "Contact admin@evil-phish.xyz or visit http://185.199.110.23/login?redirect=https://other.top "
        "Hash: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    iocs = extract_iocs_from_text(text)
    assert "185.199.110.23" in iocs["ip"]
    assert "admin@evil-phish.xyz" in iocs["email"]
    assert "evil-phish.xyz" in iocs["domain"]
    assert any("185.199.110.23" in u for u in iocs["url"])
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in iocs["hash"]

    u_res = analyze_url_static("http://login-update.xyz/verify?redirect=http://bad.top", anchor_text="https://microsoft.com")
    assert "High-Risk TLD (.xyz)" in u_res["flags"]
    assert "Open Redirect Parameter" in u_res["flags"]
    assert any("Anchor Text Mismatch" in f for f in u_res["flags"])


def test_file_analyzer_pe_masquerade_and_zip_inspection():
    # MZ executable pretending to be a .pdf
    pe_bytes = b"MZ" + b"\x90" * 100
    res_pe = analyze_file_bytes("statement.pdf", pe_bytes)
    assert res_pe["is_suspicious"] is True
    assert any("Executable Masquerading" in s["rule"] for s in res_pe["signals"])

    # ZIP archive containing an inner .js payload
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("payload.js", "alert('test');")
    res_zip = analyze_file_bytes("invoice.zip", buf.getvalue())
    assert res_zip["is_archive"] is True
    assert res_zip["is_suspicious"] is True
    assert "payload.js" in res_zip["zip_inspection"]["suspicious_inner"]


def test_email_upload_phishing_and_benign_samples_and_pdf_report(client, app):
    # Analyze phishing sample via POST
    resp = client.post(
        "/investigations/new",
        data={"sample_name": "phishing_sample.eml"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "High Risk" in html or "Critical Risk" in html
    assert "Domain mismatch detected!" in html
    assert "invoice.zip" in html

    with app.app_context():
        phish_inv = Investigation.query.filter_by(investigation_type="email").first()
        assert phish_inv is not None
        assert phish_inv.risk_score >= 60
        assert Alert.query.filter_by(investigation_id=phish_inv.id).count() == 1
        assert IOC.query.count() >= 3
        phish_uid = phish_inv.uid

    # Download PDF report for phishing case
    pdf_resp = client.get(f"/reports/{phish_uid}/download")
    assert pdf_resp.status_code == 200
    assert pdf_resp.mimetype == "application/pdf"
    assert pdf_resp.data.startswith(b"%PDF-")

    # Analyze benign sample
    resp2 = client.post(
        "/investigations/new",
        data={"sample_name": "benign_sample.eml"},
        follow_redirects=True,
    )
    assert resp2.status_code == 200
    assert "Low Risk" in resp2.get_data(as_text=True)


def test_domain_ip_url_hash_file_investigations_and_missing_api_key_honesty(app, client):
    with app.app_context():
        dom_inv = run_domain_investigation("login-verify.xyz", include_network=False)
        assert dom_inv.investigation_type == "domain"
        assert dom_inv.risk_score > 0
        # Missing keys must clearly state Not Configured rather than fabricating Clean/Malicious
        assert dom_inv.analysis_results["threat_intel_summary"]["virustotal"] == "Not Configured"

        ip_inv = run_ip_investigation("185.199.110.23", include_network=False)
        assert ip_inv.investigation_type == "ip"
        assert ip_inv.analysis_results["threat_intel_summary"]["abuseipdb"] == "Not Configured"

        url_inv = run_url_investigation("http://login-update.xyz/verify")
        assert url_inv.investigation_type == "url"
        assert url_inv.risk_score >= 30

        hash_inv = run_hash_investigation("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA256")
        assert hash_inv.investigation_type == "hash"

    # File upload route test
    file_resp = client.post(
        "/file",
        data={"sample_file": (io.BytesIO(b"MZ" + b"A" * 64), "dropper.exe")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert file_resp.status_code == 200
    assert "Suspicious File Extension" in file_resp.get_data(as_text=True)

    # IOC Explorer CSV & JSON exports
    csv_resp = client.get("/iocs/export?format=csv")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.mimetype
    json_resp = client.get("/iocs/export?format=json")
    assert json_resp.status_code == 200
    assert json_resp.is_json


def test_virustotal_client_handles_configured_api_and_rate_limit(app, client):
    with app.app_context():
        # Save encrypted VT key
        client.post(
            "/api-config",
            data={"provider": "virustotal", "api_key": "fake-vt-key-for-mock-test", "rate_limit_rpm": "10", "is_enabled": "on", "action": "save"},
        )

        class MockResp:
            def __init__(self, status_code, payload):
                self.status_code = status_code
                self._payload = payload

            def raise_for_status(self):
                if self.status_code >= 400:
                    raise RuntimeError("HTTP Error")

            def json(self):
                return self._payload

        vt_payload = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 7, "suspicious": 1, "undetected": 64, "harmless": 0},
                    "reputation": -45,
                }
            }
        }
        with patch("app.intelligence.base.requests.get", return_value=MockResp(200, vt_payload)):
            inv = run_hash_investigation("a" * 64, "SHA256")
            assert inv.analysis_results["threat_intel_summary"]["virustotal"] == "Malicious (7/72 engines flagged)"
            assert inv.risk_score >= 35
            assert inv.risk_level in ("Medium", "High", "Critical")

        # Verify rate limit 429 handling on fresh indicator
        with patch("app.intelligence.base.requests.get", return_value=MockResp(429, {})):
            from app.intelligence.virustotal import query_virustotal
            res = query_virustotal("hash", "b" * 64)
            assert res["status"] == "rate_limited"
            assert res["reputation"] == "Unavailable"
