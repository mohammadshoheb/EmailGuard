from app.extensions import db
from app.models import APIConfig, Alert, AttachmentRecord, IOC, Investigation, InvestigationIOC
from app.utils.security import decrypt_secret, encrypt_secret, mask_secret
from app.utils.validators import identify_hash, validate_domain, validate_ip, validate_url


def test_all_primary_routes_render(client):
    routes = [
        "/",
        "/investigations/new",
        "/investigations",
        "/domain",
        "/ip",
        "/url",
        "/hash",
        "/file",
        "/iocs",
        "/threat-intelligence",
        "/api-config",
        "/reports",
        "/settings",
        "/search?q=test",
        "/health",
    ]
    for route in routes:
        resp = client.get(route)
        assert resp.status_code == 200, f"Route {route} failed with {resp.status_code}"


def test_dashboard_metrics_reflect_real_database_only(app, client):
    resp = client.get("/")
    html = resp.get_data(as_text=True)
    assert "Total Analyses" in html
    assert "No investigations recorded in the database yet." in html

    with app.app_context():
        inv1 = Investigation(
            uid="EG-2026-0001",
            investigation_type="email",
            target="Urgent: Account Suspended",
            status="Open",
            risk_score=92,
            risk_level="High",
            threat_category="Phishing",
            verdict_summary="This email is likely a Phishing Attempt",
            analysis_duration_ms=2300,
        )
        inv2 = Investigation(
            uid="EG-2026-0002",
            investigation_type="email",
            target="Monthly Invoice Receipt",
            status="Closed",
            risk_score=10,
            risk_level="Low",
            threat_category="Clean",
            verdict_summary="No suspicious indicators identified",
            analysis_duration_ms=1100,
        )
        db.session.add_all([inv1, inv2])
        db.session.commit()

    resp2 = client.get("/")
    html2 = resp2.get_data(as_text=True)
    assert "EG-2026-0001" in html2
    assert "EG-2026-0002" in html2
    assert "Urgent: Account Suspended" in html2


def test_investigation_detail_and_case_management(app, client):
    with app.app_context():
        inv = Investigation(
            uid="EG-2026-0100",
            investigation_type="email",
            target="Urgent: Your Account Will Be Suspended!",
            status="Open",
            risk_score=92,
            risk_level="High",
            threat_category="Phishing",
            verdict_summary="This email is likely a Phishing Attempt",
            risk_reasons=[
                {"rule": "SPF/DKIM/DMARC Failure", "points": 35, "severity": "High", "detail": "Authentication failed"},
                {"rule": "Domain Mismatch", "points": 25, "severity": "High", "detail": "From != Return-Path"},
            ],
            analysis_results={
                "email_details": {
                    "subject": "Urgent: Your Account Will Be Suspended!",
                    "from": "security@contoso-example.com",
                    "to": "user@company.com",
                    "date": "Dec 30, 2026, 14:32:18",
                },
                "header_analysis": {
                    "spf": "Fail",
                    "dkim": "Fail",
                    "dmarc": "Fail",
                    "from_domain": "contoso-example.com",
                    "return_path": "<bounce@mailer.example.net>",
                    "domain_mismatch": True,
                },
                "url_analysis": {
                    "total_count": 2,
                    "suspicious_count": 1,
                    "malicious_domains": 1,
                    "example_url": "http://login-update.xyz/verify",
                    "items": [{"url": "http://login-update.xyz/verify", "domain": "login-update.xyz", "flags": ["Suspicious TLD"], "reputation": "Malicious"}],
                },
                "ioc_summary": {
                    "ip": "185.199.110.23",
                    "domain": "login-update.xyz",
                    "url": "http://login-update.xyz/verify",
                    "hash": "a3f5e2d9...7f4c",
                },
                "threat_intel_summary": {
                    "virustotal": "Not Configured",
                    "abuseipdb": "Not Configured",
                    "urlscan_otx": "Not Configured",
                    "reputation": "Unavailable / Local Only",
                },
            },
            ai_insights={
                "summary": "This email shows strong characteristics of a phishing attempt, including domain spoofing, suspicious links and a risky attachment.",
            },
            raw_content_preview="<script>alert(1)</script>Received: from mail.example.net",
            file_size_bytes=23961,
            analysis_duration_ms=2300,
        )
        db.session.add(inv)
        db.session.flush()
        db.session.add(
            AttachmentRecord(
                investigation_id=inv.id,
                filename="invoice.zip",
                extension="zip",
                mime_type="application/zip",
                size_bytes=862208,
                sha256="a3f5e2d9" * 8,
                is_archive=True,
                is_suspicious=True,
            )
        )
        ioc = IOC(ioc_type="ip", value="185.199.110.23", reputation="Malicious")
        db.session.add(ioc)
        db.session.flush()
        db.session.add(InvestigationIOC(investigation_id=inv.id, ioc_id=ioc.id, context="Originating IP"))
        db.session.commit()

    resp = client.get("/investigations/EG-2026-0100")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "92" in body
    assert "High Risk" in body
    assert "Domain mismatch detected!" in body
    assert "invoice.zip" in body
    # Ensure raw preview script tag is HTML-escaped
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body

    # Status update & note creation
    r_status = client.post("/investigations/EG-2026-0100/status", data={"status": "In Progress"}, follow_redirects=True)
    assert r_status.status_code == 200
    assert "In Progress" in r_status.get_data(as_text=True)

    r_note = client.post("/investigations/EG-2026-0100/notes", data={"content": "Confirmed phishing campaign."}, follow_redirects=True)
    assert r_note.status_code == 200
    assert "Confirmed phishing campaign." in r_note.get_data(as_text=True)


def test_api_key_encryption_and_non_exposure(app, client):
    secret = "vt_super_secret_test_key_998877"
    resp = client.post(
        "/api-config",
        data={"provider": "virustotal", "api_key": secret, "rate_limit_rpm": "4", "is_enabled": "on", "action": "save"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert secret not in html
    assert "8877" in html or "Key Saved" in html

    with app.app_context():
        cfg = APIConfig.query.filter_by(provider="virustotal").first()
        assert cfg.encrypted_api_key != secret
        assert decrypt_secret(cfg.encrypted_api_key) == secret
        assert mask_secret(secret).endswith("8877")


def test_validators():
    assert validate_domain("EXAMPLE.COM")[0] is True
    assert validate_domain("https://example.com")[0] is False
    assert validate_ip("185.199.110.23")[2] == "IPv4"
    assert validate_ip("2001:db8::1")[2] == "IPv6"
    assert validate_ip("999.999.1.1")[0] is False
    assert validate_url("https://login-update.xyz/verify")[0] is True
    assert identify_hash("d41d8cd98f00b204e9800998ecf8427e")[2] == "MD5"
    assert identify_hash("da39a3ee5e6b4b0d3255bfef95601890afd80709")[2] == "SHA1"
    assert identify_hash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")[2] == "SHA256"
    assert identify_hash("not-a-hash")[0] is False


def test_dynamic_analyst_profile_enter_your_name(app, client):
    # By default, no hardcoded analyst name is assumed; UI prompts "Enter your name"
    home = client.get("/")
    html = home.get_data(as_text=True)
    assert "Enter your name" in html
    assert "Shoheb" not in html

    # Submitting a custom analyst name updates the session profile and attributes investigations
    resp = client.post(
        "/profile/analyst",
        data={"analyst_name": "Aarav Verma", "action": "set"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "Aarav Verma" in body
    assert "Active SOC Analyst Profile Not Set" not in body

    # Investigation created during this session is attributed to Aarav Verma
    inv_resp = client.post(
        "/url",
        data={"target_url": "https://example.com/login"},
        follow_redirects=True,
    )
    assert inv_resp.status_code == 200
    assert "Aarav Verma" in inv_resp.get_data(as_text=True)

    # Clearing profile returns to Enter your name prompt
    clr = client.post("/profile/analyst", data={"action": "clear"}, follow_redirects=True)
    assert "Enter your name" in clr.get_data(as_text=True)
