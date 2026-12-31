import base64

from app.intelligence.base import (
    check_rate_limit,
    get_cached_intel,
    get_provider_credentials,
    make_result,
    safe_api_get,
    save_cached_intel,
)


def query_virustotal(ioc_type: str, ioc_value: str) -> dict:
    """Query official VirusTotal v3 API for ip, domain, url, or hash."""
    provider = "virustotal"
    ready, api_key, rpm, _ = get_provider_credentials(provider)
    if not ready:
        return make_result(
            "VirusTotal",
            "not_configured",
            "API key missing or disabled. Configure VirusTotal in API Configuration.",
        )

    cached = get_cached_intel(provider, ioc_type, ioc_value)
    if cached:
        return cached

    if not check_rate_limit(provider, rpm):
        return make_result("VirusTotal", "rate_limited", "Local RPM rate limit reached; retry shortly.")

    endpoint_map = {
        "hash": f"https://www.virustotal.com/api/v3/files/{ioc_value}",
        "ip": f"https://www.virustotal.com/api/v3/ip_addresses/{ioc_value}",
        "domain": f"https://www.virustotal.com/api/v3/domains/{ioc_value}",
    }
    if ioc_type == "url":
        url_id = base64.urlsafe_b64encode(ioc_value.encode("utf-8")).decode("ascii").rstrip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    elif ioc_type in endpoint_map:
        endpoint = endpoint_map[ioc_type]
    else:
        return make_result("VirusTotal", "unsupported", f"IOC type '{ioc_type}' not supported by VirusTotal lookup.")

    code, data, err = safe_api_get(endpoint, headers={"x-apikey": api_key, "Accept": "application/json"})
    if code == 404:
        res = make_result("VirusTotal", "not_found", "No record found in VirusTotal dataset.", reputation="Unavailable")
        save_cached_intel(provider, ioc_type, ioc_value, "not_found", res)
        return res
    if code != 200 or not data:
        res = make_result("VirusTotal", "rate_limited" if code == 429 else "error", err)
        return res

    attrs = (data.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    mal = int(stats.get("malicious", 0))
    susp = int(stats.get("suspicious", 0))
    total = sum(int(stats.get(k, 0)) for k in ("malicious", "suspicious", "undetected", "harmless"))

    if mal > 0:
        rep = "Malicious"
        summary = f"Malicious ({mal}/{total} engines flagged)"
    elif susp > 0:
        rep = "Suspicious"
        summary = f"Suspicious ({susp}/{total} engines flagged)"
    elif total > 0:
        rep = "Clean"
        summary = f"Clean (0/{total} detections)"
    else:
        rep = "Unavailable"
        summary = "No engine analysis statistics available."

    res = make_result(
        "VirusTotal",
        "ok",
        summary,
        malicious_count=mal,
        total_engines=total,
        reputation=rep,
        details={
            "reputation_score": attrs.get("reputation"),
            "categories": attrs.get("categories", {}),
            "popular_threat_label": (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label"),
            "meaningful_name": attrs.get("meaningful_name"),
            "type_description": attrs.get("type_description"),
            "stats": stats,
        },
    )
    save_cached_intel(provider, ioc_type, ioc_value, "ok", res)
    return res
