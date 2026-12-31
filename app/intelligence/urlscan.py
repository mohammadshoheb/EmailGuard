from app.intelligence.base import (
    check_rate_limit,
    get_cached_intel,
    get_provider_credentials,
    make_result,
    safe_api_get,
    save_cached_intel,
)


def query_urlscan(ioc_type: str, ioc_value: str) -> dict:
    """Query URLScan.io search API for existing public scan verdicts."""
    provider = "urlscan"
    ready, api_key, rpm, _ = get_provider_credentials(provider)
    if not ready:
        return make_result(
            "URLScan.io",
            "not_configured",
            "API key missing or disabled. Configure URLScan.io in API Configuration.",
        )

    cached = get_cached_intel(provider, ioc_type, ioc_value)
    if cached:
        return cached

    if not check_rate_limit(provider, rpm):
        return make_result("URLScan.io", "rate_limited", "Local RPM rate limit reached; retry shortly.")

    if ioc_type == "domain":
        q = f"domain:{ioc_value}"
    elif ioc_type == "url":
        q = f'page.url:"{ioc_value}"'
    elif ioc_type == "ip":
        q = f"page.ip:{ioc_value}"
    else:
        return make_result("URLScan.io", "unsupported", f"IOC type '{ioc_type}' unsupported by URLScan.")

    code, data, err = safe_api_get(
        "https://urlscan.io/api/v1/search/",
        headers={"API-Key": api_key, "Accept": "application/json"},
        params={"q": q, "size": 5},
    )
    if code != 200 or not data:
        return make_result("URLScan.io", "rate_limited" if code == 429 else "error", err)

    results = data.get("results") or []
    if not results:
        res = make_result("URLScan.io", "not_found", "No historical URLScan.io captures found.", reputation="Unavailable")
        save_cached_intel(provider, ioc_type, ioc_value, "not_found", res)
        return res

    malicious_hits = sum(1 for r in results if (r.get("verdicts") or {}).get("overall", {}).get("malicious"))
    rep = "Malicious" if malicious_hits > 0 else "Clean"
    summary = (
        f"Malicious verdict in {malicious_hits}/{len(results)} recent scan(s)"
        if malicious_hits
        else f"Clean across {len(results)} recent scan(s)"
    )

    latest = results[0]
    res = make_result(
        "URLScan.io",
        "ok",
        summary,
        malicious_count=malicious_hits,
        total_engines=len(results),
        reputation=rep,
        details={
            "total_hits": data.get("total", len(results)),
            "latest_page_url": (latest.get("page") or {}).get("url"),
            "latest_domain": (latest.get("page") or {}).get("domain"),
            "latest_ip": (latest.get("page") or {}).get("ip"),
            "scan_result_url": latest.get("result"),
        },
    )
    save_cached_intel(provider, ioc_type, ioc_value, "ok", res)
    return res
