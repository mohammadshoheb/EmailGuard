from urllib.parse import quote

from app.intelligence.base import (
    check_rate_limit,
    get_cached_intel,
    get_provider_credentials,
    make_result,
    safe_api_get,
    save_cached_intel,
)


def query_otx(ioc_type: str, ioc_value: str) -> dict:
    """Query AlienVault OTX API v1 for threat pulse correlations."""
    provider = "alienvault_otx"
    ready, api_key, rpm, _ = get_provider_credentials(provider)
    if not ready:
        return make_result(
            "AlienVault OTX",
            "not_configured",
            "API key missing or disabled. Configure AlienVault OTX in API Configuration.",
        )

    cached = get_cached_intel(provider, ioc_type, ioc_value)
    if cached:
        return cached

    if not check_rate_limit(provider, rpm):
        return make_result("AlienVault OTX", "rate_limited", "Local RPM rate limit reached; retry shortly.")

    section_map = {
        "ip": f"IPv4/{ioc_value}/general" if ":" not in ioc_value else f"IPv6/{ioc_value}/general",
        "domain": f"domain/{ioc_value}/general",
        "hash": f"file/{ioc_value}/general",
        "url": f"url/{quote(ioc_value, safe='')}/general",
    }
    if ioc_type not in section_map:
        return make_result("AlienVault OTX", "unsupported", f"Unsupported IOC type '{ioc_type}'.")

    code, data, err = safe_api_get(
        f"https://otx.alienvault.com/api/v1/indicators/{section_map[ioc_type]}",
        headers={"X-OTX-API-KEY": api_key, "Accept": "application/json"},
    )
    if code == 404:
        res = make_result("AlienVault OTX", "not_found", "No OTX indicator record found.", reputation="Unavailable")
        save_cached_intel(provider, ioc_type, ioc_value, "not_found", res)
        return res
    if code != 200 or not data:
        return make_result("AlienVault OTX", "rate_limited" if code == 429 else "error", err)

    pulse_info = data.get("pulse_info") or {}
    pulse_count = int(pulse_info.get("count", 0))
    pulses = [p.get("name") for p in (pulse_info.get("pulses") or [])[:5] if p.get("name")]

    if pulse_count >= 3:
        rep = "Malicious"
        summary = f"Referenced in {pulse_count} threat pulse(s)"
    elif pulse_count > 0:
        rep = "Suspicious"
        summary = f"Referenced in {pulse_count} threat pulse(s)"
    else:
        rep = "Clean"
        summary = "0 OTX threat pulses linked"

    res = make_result(
        "AlienVault OTX",
        "ok",
        summary,
        malicious_count=1 if pulse_count > 0 else 0,
        total_engines=1,
        reputation=rep,
        details={
            "pulse_count": pulse_count,
            "pulses": pulses,
            "asn": data.get("asn"),
            "country_name": data.get("country_name"),
        },
    )
    save_cached_intel(provider, ioc_type, ioc_value, "ok", res)
    return res
