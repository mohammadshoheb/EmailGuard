from app.intelligence.base import (
    check_rate_limit,
    get_cached_intel,
    get_provider_credentials,
    make_result,
    safe_api_get,
    save_cached_intel,
)


def query_shodan(ip_address: str) -> dict:
    """Query optional Shodan API for exposed ports, banners, and host intelligence."""
    provider = "shodan"
    ready, api_key, rpm, _ = get_provider_credentials(provider)
    if not ready:
        return make_result(
            "Shodan",
            "not_configured",
            "API key missing or disabled. Configure Shodan in API Configuration.",
        )

    cached = get_cached_intel(provider, "ip", ip_address)
    if cached:
        return cached

    if not check_rate_limit(provider, rpm):
        return make_result("Shodan", "rate_limited", "Local RPM rate limit reached; retry shortly.")

    code, data, err = safe_api_get(
        f"https://api.shodan.io/shodan/host/{ip_address}",
        params={"key": api_key},
    )
    if code == 404:
        res = make_result("Shodan", "not_found", "No open ports/services indexed on Shodan.", reputation="Clean")
        save_cached_intel(provider, "ip", ip_address, "not_found", res)
        return res
    if code != 200 or not data:
        return make_result("Shodan", "rate_limited" if code == 429 else "error", err)

    ports = data.get("ports") or []
    vulns = data.get("vulns") or []
    rep = "Suspicious" if vulns else "Clean"
    summary = f"Open ports: {len(ports)} ({', '.join(map(str, ports[:6])) or 'None'}); CVEs: {len(vulns)}"

    res = make_result(
        "Shodan",
        "ok",
        summary,
        malicious_count=1 if vulns else 0,
        total_engines=1,
        reputation=rep,
        details={
            "ports": ports,
            "vulns": vulns[:15],
            "org": data.get("org"),
            "isp": data.get("isp"),
            "asn": data.get("asn"),
            "hostnames": data.get("hostnames", []),
            "country_name": data.get("country_name"),
            "city": data.get("city"),
        },
    )
    save_cached_intel(provider, "ip", ip_address, "ok", res)
    return res
