from datetime import datetime, timezone
from pathlib import Path
import time

from flask import current_app

from app.analyzers.domain_analyzer import analyze_domain
from app.analyzers.email_analyzer import analyze_email_bytes
from app.analyzers.file_analyzer import analyze_file_bytes
from app.analyzers.hash_analyzer import analyze_hash_local
from app.analyzers.ip_analyzer import analyze_ip
from app.analyzers.risk_scorer import evaluate_risk
from app.analyzers.url_analyzer import analyze_url_static
from app.extensions import db
from app.intelligence.coordinator import enrich_indicator
from app.models import Alert, AttachmentRecord, IOC, Investigation, InvestigationIOC
from app.services.ai_insights_service import generate_ai_insights
from app.services.bootstrap import get_app_settings_dict
from app.utils.security import quarantine_filename


def _generate_uid() -> str:
    """Create unique readable SOC investigation ID like EG-2026-0001."""
    year = datetime.now(timezone.utc).year
    prefix = f"EG-{year}-"
    count = Investigation.query.filter(Investigation.uid.like(f"{prefix}%")).count()
    seq = count + 1
    while Investigation.query.filter_by(uid=f"{prefix}{seq:04d}").first():
        seq += 1
    return f"{prefix}{seq:04d}"


def _upsert_ioc(
    investigation: Investigation,
    ioc_type: str,
    value: str,
    context: str,
    intel_bundle: dict | None = None,
    local_reputation: str | None = None,
) -> IOC:
    """Create or update an IOC record and link it to the investigation."""
    now = datetime.now(timezone.utc)
    norm_val = value.strip()
    if ioc_type in ("domain", "email", "hash"):
        norm_val = norm_val.lower()

    ioc = IOC.query.filter_by(ioc_type=ioc_type, value=norm_val).first()
    if not ioc:
        ioc = IOC(
            ioc_type=ioc_type,
            value=norm_val,
            reputation=local_reputation or "Unknown",
            confidence=0,
            detection_count=0,
            total_engines=0,
            source_summary="Local Static Heuristics" if local_reputation else "Extracted Locally",
            first_seen=now,
            last_seen=now,
        )
        db.session.add(ioc)
        db.session.flush()
    else:
        ioc.last_seen = now
        if local_reputation and ioc.reputation == "Unknown":
            ioc.reputation = local_reputation
            ioc.source_summary = "Local Static Heuristics"

    if intel_bundle:
        rep = intel_bundle.get("overall_reputation", "Unknown")
        if rep != "Unknown":
            ioc.reputation = rep
        elif local_reputation and ioc.reputation == "Unknown":
            ioc.reputation = local_reputation
        ioc.detection_count = max(ioc.detection_count, int(intel_bundle.get("malicious_count", 0)))
        ioc.total_engines = max(ioc.total_engines, int(intel_bundle.get("total_engines", 0)))
        if intel_bundle.get("configured_sources", 0) > 0:
            ioc.source_summary = f"{intel_bundle.get('configured_sources', 0)} configured provider(s)"
        elif local_reputation:
            ioc.source_summary = "Local Static Heuristics (No API Keys)"
        else:
            ioc.source_summary = "No API Keys Configured"
        ioc.intel_data = {"providers": intel_bundle.get("providers", [])}
        ioc.last_checked_at = now

    link = InvestigationIOC.query.filter_by(investigation_id=investigation.id, ioc_id=ioc.id).first()
    if not link:
        db.session.add(InvestigationIOC(investigation_id=investigation.id, ioc_id=ioc.id, context=context))
    return ioc


def _maybe_create_alert(inv: Investigation) -> None:
    """Create SOC alert automatically for High or Critical risk findings."""
    if inv.risk_score >= 60:
        db.session.add(
            Alert(
                investigation_id=inv.id,
                title=f"{inv.risk_level} Risk {inv.investigation_type.upper()} ({inv.uid})",
                message=f"{inv.target[:120]} scored {inv.risk_score}/100 ({inv.threat_category}).",
                severity=inv.risk_level,
                is_read=False,
            )
        )


def _auto_enrich_enabled() -> bool:
    settings = get_app_settings_dict()
    return settings.get("auto_enrich_iocs", "true") == "true"


def _save_quarantine_bytes(original_filename: str, data: bytes) -> str:
    """Persist uploaded sample safely inside uploads/ without execute permissions."""
    _, stored_name = quarantine_filename(original_filename)
    dest = Path(current_app.config["UPLOAD_FOLDER"]) / stored_name
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return stored_name


def process_email_upload(uploaded_file=None, sample_name: str = "") -> Investigation:
    """Validate, quarantine, analyze, enrich, score, and persist an uploaded .eml/.msg email."""
    t0 = time.perf_counter()
    if sample_name:
        safe_sample = Path(sample_name).name
        sample_path = Path(current_app.config["SAMPLES_FOLDER"]) / safe_sample
        if not sample_path.is_file():
            raise ValueError("Requested sample email file was not found.")
        filename = safe_sample
        raw_bytes = sample_path.read_bytes()
    else:
        if not uploaded_file or not uploaded_file.filename:
            raise ValueError("Please select an .eml or .msg file to analyze.")
        filename = uploaded_file.filename
        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        if ext not in current_app.config["ALLOWED_EMAIL_EXTENSIONS"]:
            raise ValueError("Unsupported file format. Please upload a .eml or .msg email file.")
        raw_bytes = uploaded_file.read()
        if not raw_bytes:
            raise ValueError("Uploaded email file is empty.")

    _save_quarantine_bytes(filename, raw_bytes)
    settings = get_app_settings_dict()
    analyst_name = settings.get("analyst_name", current_app.config.get("DEFAULT_ANALYST_NAME", "Shoheb"))

    parsed = analyze_email_bytes(filename, raw_bytes)
    signals = list(parsed["signals"])

    # Enrich primary indicators if enabled (strictly no fake intel when keys absent)
    provider_rows: list[dict] = []
    intel_summary = {
        "virustotal": "Not Configured",
        "abuseipdb": "Not Configured",
        "urlscan_otx": "Not Configured",
        "reputation": "Unavailable (Configure API Keys)",
    }

    primary_ip = parsed["header_analysis"].get("originating_ip", "")
    primary_url = parsed["url_analysis"].get("example_url", "")
    primary_domain = parsed["header_analysis"].get("from_domain", "")

    enrich_bundles: dict[tuple[str, str], dict] = {}
    if _auto_enrich_enabled():
        if primary_url:
            b_url = enrich_indicator("url", primary_url)
            enrich_bundles[("url", primary_url)] = b_url
            provider_rows.extend(b_url["providers"])
            signals.extend(b_url["signals"])
            intel_summary["virustotal"] = b_url["summary_card"]["virustotal"]
            intel_summary["urlscan_otx"] = b_url["summary_card"]["urlscan_otx"]
            intel_summary["reputation"] = b_url["summary_card"]["reputation"]
        if primary_ip and primary_ip != "Not Identified":
            b_ip = enrich_indicator("ip", primary_ip)
            enrich_bundles[("ip", primary_ip)] = b_ip
            provider_rows.extend(b_ip["providers"])
            signals.extend(b_ip["signals"])
            intel_summary["abuseipdb"] = b_ip["summary_card"]["abuseipdb"]
            if intel_summary["reputation"].startswith("Unavailable"):
                intel_summary["reputation"] = b_ip["summary_card"]["reputation"]
        elif primary_domain and primary_domain != "—":
            b_dom = enrich_indicator("domain", primary_domain)
            enrich_bundles[("domain", primary_domain)] = b_dom
            provider_rows.extend(b_dom["providers"])
            signals.extend(b_dom["signals"])
            intel_summary["virustotal"] = b_dom["summary_card"]["virustotal"]
            intel_summary["urlscan_otx"] = b_dom["summary_card"]["urlscan_otx"]
            intel_summary["reputation"] = b_dom["summary_card"]["reputation"]

    risk = evaluate_risk(
        signals,
        default_category="Clean",
        benign_summary="No phishing, spoofing, or malicious attachment indicators detected.",
    )

    attachments = parsed["attachments"]
    att_summary = {
        "count": len(attachments),
        "suspicious_count": sum(1 for a in attachments if a.get("is_suspicious")),
    }

    analysis_results = {
        "email_details": parsed["email_details"],
        "header_analysis": parsed["header_analysis"],
        "url_analysis": parsed["url_analysis"],
        "attachment_analysis": att_summary,
        "ioc_summary": parsed["ioc_summary"],
        "threat_intel_summary": intel_summary,
        "threat_intel_providers": provider_rows,
    }

    ai_insights = generate_ai_insights(
        "email",
        parsed["subject"],
        risk["risk_score"],
        risk["risk_level"],
        risk["threat_category"],
        risk["risk_reasons"],
        analysis_results,
    )

    duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
    inv = Investigation(
        uid=_generate_uid(),
        investigation_type="email",
        target=parsed["subject"][:500],
        status="Open",
        risk_score=risk["risk_score"],
        risk_level=risk["risk_level"],
        threat_category=risk["threat_category"],
        verdict_summary=risk["verdict_summary"],
        risk_reasons=risk["risk_reasons"],
        analysis_results=analysis_results,
        ai_insights=ai_insights,
        raw_content_preview=parsed["raw_preview"],
        file_size_bytes=len(raw_bytes),
        analysis_duration_ms=duration_ms,
        analyst_name=analyst_name,
    )
    db.session.add(inv)
    db.session.flush()

    for att in attachments:
        db.session.add(
            AttachmentRecord(
                investigation_id=inv.id,
                filename=att["filename"][:255],
                extension=att["extension"][:32],
                mime_type=att["mime_type"][:128],
                size_bytes=att["size_bytes"],
                sha256=att["hashes"]["sha256"],
                md5=att["hashes"]["md5"],
                sha1=att["hashes"]["sha1"],
                is_archive=att["is_archive"],
                is_suspicious=att["is_suspicious"],
                risk_notes=att["risk_notes"],
            )
        )

    suspicious_url_set = {u["url"] for u in parsed["url_analysis"]["items"] if u.get("flags")}
    suspicious_dom_set = {u["domain"] for u in parsed["url_analysis"]["items"] if u.get("flags") and u.get("domain")}
    suspicious_hash_set = {a["hashes"]["sha256"].lower() for a in attachments if a.get("is_suspicious")}

    for ioc_type, values in parsed["iocs"].items():
        for val in values[:50]:
            bundle = enrich_bundles.get((ioc_type, val))
            local_rep = None
            if (ioc_type == "url" and val in suspicious_url_set) or (
                ioc_type == "domain" and val.lower() in suspicious_dom_set
            ) or (ioc_type == "hash" and val.lower() in suspicious_hash_set):
                local_rep = "Suspicious"
            _upsert_ioc(inv, ioc_type, val, f"Extracted from email ({ioc_type})", bundle, local_reputation=local_rep)

    _maybe_create_alert(inv)
    db.session.commit()
    return inv


def run_domain_investigation(domain: str, include_network: bool = True) -> Investigation:
    """Investigate a domain via DNS, WHOIS, SSL/TLS, and Threat Intel."""
    t0 = time.perf_counter()
    dom_res = analyze_domain(domain, include_network=include_network)
    signals = list(dom_res["signals"])
    intel = enrich_indicator("domain", domain) if _auto_enrich_enabled() else {
        "providers": [],
        "signals": [],
        "summary_card": {"virustotal": "Disabled", "abuseipdb": "Not Applicable", "urlscan_otx": "Disabled", "reputation": "Disabled"},
    }
    signals.extend(intel["signals"])

    risk = evaluate_risk(signals, default_category="Clean", benign_summary="Domain DNS, WHOIS, and TLS checks show low risk.")
    dns_rec = dom_res["dns"].get("records", {})
    whois_info = dom_res["whois"]
    ssl_info = dom_res["ssl"]

    analysis_results = {
        "header_analysis": {
            "spf": "Pass" if dom_res["dns"].get("spf") else "Missing",
            "dkim": "DNS Policy Domain",
            "dmarc": "Pass" if dom_res["dns"].get("dmarc") else "Missing",
            "from_domain": domain,
            "return_path": whois_info.get("registrar", "Unknown"),
            "domain_mismatch": False,
            "a_records": dns_rec.get("A", []),
            "aaaa_records": dns_rec.get("AAAA", []),
            "mx_records": dns_rec.get("MX", []),
            "ns_records": dns_rec.get("NS", []),
            "txt_records": dns_rec.get("TXT", []),
            "cname_records": dns_rec.get("CNAME", []),
            "whois_created": whois_info.get("creation_date"),
            "whois_expires": whois_info.get("expiration_date"),
            "whois_age_days": whois_info.get("age_days"),
            "ssl_issuer": ssl_info.get("issuer_org", "Unavailable"),
            "ssl_valid_to": ssl_info.get("valid_to", "Unavailable"),
        },
        "url_analysis": {"total_count": 0, "suspicious_count": 0, "malicious_domains": 1 if risk["risk_score"] >= 60 else 0, "items": []},
        "ioc_summary": {"ip": ", ".join(dns_rec.get("A", [])[:2]) or "None", "domain": domain, "url": "None", "hash": "None"},
        "threat_intel_summary": intel["summary_card"],
        "threat_intel_providers": intel["providers"],
        "domain_details": dom_res,
    }
    ai_insights = generate_ai_insights("domain", domain, risk["risk_score"], risk["risk_level"], risk["threat_category"], risk["risk_reasons"], analysis_results)

    inv = Investigation(
        uid=_generate_uid(),
        investigation_type="domain",
        target=domain,
        status="Open",
        risk_score=risk["risk_score"],
        risk_level=risk["risk_level"],
        threat_category=risk["threat_category"],
        verdict_summary=risk["verdict_summary"],
        risk_reasons=risk["risk_reasons"],
        analysis_results=analysis_results,
        ai_insights=ai_insights,
        raw_content_preview=f"Domain: {domain}\nWHOIS: {whois_info}\nDNS: {dns_rec}\nSSL: {ssl_info}",
        analysis_duration_ms=max(1, int((time.perf_counter() - t0) * 1000)),
        analyst_name=get_app_settings_dict().get("analyst_name", "Shoheb"),
    )
    db.session.add(inv)
    db.session.flush()
    _upsert_ioc(inv, "domain", domain, "Primary Domain Target", intel)
    for ip_addr in dns_rec.get("A", [])[:10]:
        _upsert_ioc(inv, "ip", ip_addr, f"A Record of {domain}")
    _maybe_create_alert(inv)
    db.session.commit()
    return inv


def run_ip_investigation(ip_address: str, include_network: bool = True) -> Investigation:
    """Investigate an IPv4/IPv6 address across geolocation and Threat Intel."""
    t0 = time.perf_counter()
    ip_res = analyze_ip(ip_address, include_network=include_network)
    signals = list(ip_res["signals"])
    intel = enrich_indicator("ip", ip_address) if _auto_enrich_enabled() else {
        "providers": [], "signals": [],
        "summary_card": {"virustotal": "Disabled", "abuseipdb": "Disabled", "urlscan_otx": "Disabled", "reputation": "Disabled"},
    }
    signals.extend(intel["signals"])

    risk = evaluate_risk(signals, default_category="Clean", benign_summary="No malicious abuse or threat intelligence reports linked to this IP.")
    geo = ip_res["geo"]
    analysis_results = {
        "header_analysis": {
            "spf": "Not Applicable",
            "dkim": "Not Applicable",
            "dmarc": "Not Applicable",
            "from_domain": f"{geo.get('country', 'Unknown')} ({geo.get('city', 'Unknown')})",
            "return_path": f"{geo.get('asn', 'Unknown')} · {geo.get('isp', 'Unknown')}",
            "domain_mismatch": False,
            "ip_version": ip_res["version"],
            "ptr_hostname": ip_res["ptr"],
            "organization": geo.get("org", "Unknown"),
            "is_public": ip_res["is_public"],
        },
        "url_analysis": {"total_count": 0, "suspicious_count": 0, "malicious_domains": 0, "items": []},
        "ioc_summary": {"ip": ip_address, "domain": ip_res["ptr"] if ip_res["ptr"] not in ("None", "Unavailable") else "None", "url": "None", "hash": "None"},
        "threat_intel_summary": intel["summary_card"],
        "threat_intel_providers": intel["providers"],
        "ip_details": ip_res,
    }
    ai_insights = generate_ai_insights("ip", ip_address, risk["risk_score"], risk["risk_level"], risk["threat_category"], risk["risk_reasons"], analysis_results)

    inv = Investigation(
        uid=_generate_uid(),
        investigation_type="ip",
        target=ip_address,
        status="Open",
        risk_score=risk["risk_score"],
        risk_level=risk["risk_level"],
        threat_category=risk["threat_category"],
        verdict_summary=risk["verdict_summary"],
        risk_reasons=risk["risk_reasons"],
        analysis_results=analysis_results,
        ai_insights=ai_insights,
        raw_content_preview=f"IP: {ip_address} ({ip_res['version']})\nPTR: {ip_res['ptr']}\nGeo: {geo}",
        analysis_duration_ms=max(1, int((time.perf_counter() - t0) * 1000)),
        analyst_name=get_app_settings_dict().get("analyst_name", "Shoheb"),
    )
    db.session.add(inv)
    db.session.flush()
    _upsert_ioc(inv, "ip", ip_address, "Primary IP Target", intel)
    _maybe_create_alert(inv)
    db.session.commit()
    return inv


def run_url_investigation(target_url: str) -> Investigation:
    """Safely investigate a URL via static parsing and external sandbox/intel APIs (never connects directly)."""
    t0 = time.perf_counter()
    u_res = analyze_url_static(target_url)
    signals = list(u_res["signals"])
    intel = enrich_indicator("url", target_url) if _auto_enrich_enabled() else {
        "providers": [], "signals": [],
        "summary_card": {"virustotal": "Disabled", "abuseipdb": "Not Applicable", "urlscan_otx": "Disabled", "reputation": "Disabled"},
    }
    signals.extend(intel["signals"])

    risk = evaluate_risk(signals, default_category="Clean", benign_summary="Static URL structure shows no overt phishing anomalies.")
    analysis_results = {
        "header_analysis": {
            "spf": "Not Applicable",
            "dkim": "Not Applicable",
            "dmarc": "Not Applicable",
            "from_domain": u_res["host"],
            "return_path": u_res["scheme"].upper(),
            "domain_mismatch": False,
            "path": u_res["path"],
            "redirect_hints": u_res["redirect_hints"],
        },
        "url_analysis": {
            "total_count": 1,
            "suspicious_count": 1 if u_res["flags"] else 0,
            "malicious_domains": 1 if risk["risk_score"] >= 60 else 0,
            "example_url": target_url,
            "alert_note": ", ".join(u_res["flags"]) if u_res["flags"] else "No suspicious URL patterns detected.",
            "items": [u_res],
        },
        "ioc_summary": {"ip": u_res["host"] if u_res["is_ip_host"] else "None", "domain": u_res["domain"], "url": target_url, "hash": "None"},
        "threat_intel_summary": intel["summary_card"],
        "threat_intel_providers": intel["providers"],
    }
    ai_insights = generate_ai_insights("url", target_url, risk["risk_score"], risk["risk_level"], risk["threat_category"], risk["risk_reasons"], analysis_results)

    inv = Investigation(
        uid=_generate_uid(),
        investigation_type="url",
        target=target_url[:500],
        status="Open",
        risk_score=risk["risk_score"],
        risk_level=risk["risk_level"],
        threat_category=risk["threat_category"],
        verdict_summary=risk["verdict_summary"],
        risk_reasons=risk["risk_reasons"],
        analysis_results=analysis_results,
        ai_insights=ai_insights,
        raw_content_preview=f"Safe Static URL Inspection (Never Visited Directly)\nURL: {target_url}\nFlags: {u_res['flags']}",
        analysis_duration_ms=max(1, int((time.perf_counter() - t0) * 1000)),
        analyst_name=get_app_settings_dict().get("analyst_name", "Shoheb"),
    )
    db.session.add(inv)
    db.session.flush()
    _upsert_ioc(inv, "url", target_url, "Primary URL Target", intel)
    if u_res["domain"] and not u_res["is_ip_host"]:
        _upsert_ioc(inv, "domain", u_res["domain"], "URL Domain")
    _maybe_create_alert(inv)
    db.session.commit()
    return inv


def run_hash_investigation(file_hash: str, hash_type: str) -> Investigation:
    """Investigate an MD5, SHA1, or SHA256 hash."""
    t0 = time.perf_counter()
    local_res = analyze_hash_local(file_hash, hash_type)
    signals = list(local_res["signals"])
    intel = enrich_indicator("hash", file_hash) if _auto_enrich_enabled() else {
        "providers": [], "signals": [],
        "summary_card": {"virustotal": "Disabled", "abuseipdb": "Not Applicable", "urlscan_otx": "Disabled", "reputation": "Disabled"},
    }
    signals.extend(intel["signals"])

    risk = evaluate_risk(signals, default_category="Clean", benign_summary="No local or external malware detections recorded for this hash.")
    analysis_results = {
        "header_analysis": {
            "spf": "Not Applicable",
            "dkim": "Not Applicable",
            "dmarc": "Not Applicable",
            "from_domain": hash_type,
            "return_path": f"{len(local_res['local_matches'])} local match(es)",
            "domain_mismatch": False,
        },
        "url_analysis": {"total_count": 0, "suspicious_count": 0, "malicious_domains": 0, "items": []},
        "ioc_summary": {"ip": "None", "domain": "None", "url": "None", "hash": file_hash},
        "threat_intel_summary": intel["summary_card"],
        "threat_intel_providers": intel["providers"],
    }
    ai_insights = generate_ai_insights("hash", file_hash, risk["risk_score"], risk["risk_level"], risk["threat_category"], risk["risk_reasons"], analysis_results)

    inv = Investigation(
        uid=_generate_uid(),
        investigation_type="hash",
        target=file_hash,
        status="Open",
        risk_score=risk["risk_score"],
        risk_level=risk["risk_level"],
        threat_category=risk["threat_category"],
        verdict_summary=risk["verdict_summary"],
        risk_reasons=risk["risk_reasons"],
        analysis_results=analysis_results,
        ai_insights=ai_insights,
        file_hash_sha256=file_hash if hash_type == "SHA256" else None,
        raw_content_preview=f"Hash Type: {hash_type}\nDigest: {file_hash}\nLocal Matches: {local_res['local_matches']}",
        analysis_duration_ms=max(1, int((time.perf_counter() - t0) * 1000)),
        analyst_name=get_app_settings_dict().get("analyst_name", "Shoheb"),
    )
    db.session.add(inv)
    db.session.flush()
    _upsert_ioc(inv, "hash", file_hash, f"Primary {hash_type} Hash Target", intel)
    _maybe_create_alert(inv)
    db.session.commit()
    return inv


def run_file_investigation(uploaded_file) -> Investigation:
    """Safely quarantine and statically inspect an uploaded file (never executes)."""
    t0 = time.perf_counter()
    if not uploaded_file or not uploaded_file.filename:
        raise ValueError("Please select a file to inspect.")
    data = uploaded_file.read()
    if not data:
        raise ValueError("Uploaded file is empty.")

    _save_quarantine_bytes(uploaded_file.filename, data)
    f_res = analyze_file_bytes(uploaded_file.filename, data, uploaded_file.mimetype)
    sha256 = f_res["hashes"]["sha256"]
    signals = list(f_res["signals"])

    intel = enrich_indicator("hash", sha256) if _auto_enrich_enabled() else {
        "providers": [], "signals": [],
        "summary_card": {"virustotal": "Disabled", "abuseipdb": "Not Applicable", "urlscan_otx": "Disabled", "reputation": "Disabled"},
    }
    signals.extend(intel["signals"])

    risk = evaluate_risk(signals, default_category="Clean", benign_summary="Static file inspection shows no hazardous signatures.")
    analysis_results = {
        "header_analysis": {
            "spf": "Not Applicable",
            "dkim": "Not Applicable",
            "dmarc": "Not Applicable",
            "from_domain": f_res["magic_label"],
            "return_path": f"Entropy: {f_res['entropy']}/8.0",
            "domain_mismatch": False,
            "md5": f_res["hashes"]["md5"],
            "sha1": f_res["hashes"]["sha1"],
            "sha256": sha256,
        },
        "url_analysis": {"total_count": 0, "suspicious_count": 0, "malicious_domains": 0, "items": []},
        "ioc_summary": {"ip": "None", "domain": "None", "url": "None", "hash": sha256},
        "threat_intel_summary": intel["summary_card"],
        "threat_intel_providers": intel["providers"],
    }
    ai_insights = generate_ai_insights("file", f_res["filename"], risk["risk_score"], risk["risk_level"], risk["threat_category"], risk["risk_reasons"], analysis_results)

    inv = Investigation(
        uid=_generate_uid(),
        investigation_type="file",
        target=f_res["filename"][:500],
        status="Open",
        risk_score=risk["risk_score"],
        risk_level=risk["risk_level"],
        threat_category=risk["threat_category"],
        verdict_summary=risk["verdict_summary"],
        risk_reasons=risk["risk_reasons"],
        analysis_results=analysis_results,
        ai_insights=ai_insights,
        file_hash_sha256=sha256,
        file_size_bytes=len(data),
        raw_content_preview=(
            f"Filename: {f_res['filename']}\nMagic: {f_res['magic_label']}\n"
            f"SHA256: {sha256}\nMD5: {f_res['hashes']['md5']}\n"
            f"Entropy: {f_res['entropy']}\nZIP Inspection: {f_res.get('zip_inspection')}"
        ),
        analysis_duration_ms=max(1, int((time.perf_counter() - t0) * 1000)),
        analyst_name=get_app_settings_dict().get("analyst_name", "Shoheb"),
    )
    db.session.add(inv)
    db.session.flush()
    db.session.add(
        AttachmentRecord(
            investigation_id=inv.id,
            filename=f_res["filename"][:255],
            extension=f_res["extension"][:32],
            mime_type=f_res["mime_type"][:128],
            size_bytes=f_res["size_bytes"],
            sha256=sha256,
            md5=f_res["hashes"]["md5"],
            sha1=f_res["hashes"]["sha1"],
            is_archive=f_res["is_archive"],
            is_suspicious=f_res["is_suspicious"],
            risk_notes=f_res["risk_notes"],
        )
    )
    _upsert_ioc(inv, "hash", sha256, "Quarantined File SHA256", intel)
    _maybe_create_alert(inv)
    db.session.commit()
    return inv
