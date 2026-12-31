from app.intelligence.base import (
    check_rate_limit,
    get_cached_intel,
    get_provider_credentials,
    make_result,
    safe_api_get,
    save_cached_intel,
)


def query_abuseipdb(ip_address: str) -> dict:
    """Query official AbuseIPDB v2 check endpoint for IP reputation and reports."""
    provider = "abuseipdb"
    ready, api_key, rpm, _ = get_provider_credentials(provider)
    if not ready:
        return make_result(
            "AbuseIPDB",
            "not_configured",
            "API key missing or disabled. Configure AbuseIPDB in API Configuration.",
        )

    cached = get_cached_intel(provider, "ip", ip_address)
    if cached:
        return cached

    if not check_rate_limit(provider, rpm):
        return make_result("AbuseIPDB", "rate_limited", "Local RPM rate limit reached; retry shortly.")

    code, data, err = safe_api_get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": ip_address, "maxAgeInDays": 90, "verbose": "true"},
    )
    if code != 200 or not data:
        return make_result("AbuseIPDB", "rate_limited" if code == 429 else "error", err)

    d = data.get("data") or {}
    score = int(d.get("abuseConfidenceScore", 0))
    reports = int(d.get("totalReports", 0))

    if score >= 50:
        rep = "Malicious"
        summary = f"Abuse Reported (Confidence: {score}%, {reports} reports)"
    elif score > 0 or reports > 0:
        rep = "Suspicious"
        summary = f"Low/Moderate Abuse Reports (Confidence: {score}%, {reports} reports)"
    else:
        rep = "Clean"
        summary = "Clean (0% abuse confidence, 0 reports)"

    res = make_result(
        "AbuseIPDB",
        "ok",
        summary,
        malicious_count=1 if score >= 50 else 0,
        total_engines=1,
        reputation=rep,
        details={
            "abuse_confidence_score": score,
            "total_reports": reports,
            "isp": d.get("isp"),
            "domain": d.get("domain"),
            "usage_type": d.get("usageType"),
            "country_code": d.get("countryCode"),
            "is_tor": d.get("isTor"),
        },
    )
    save_cached_intel(provider, "ip", ip_address, "ok", res)
    return res
