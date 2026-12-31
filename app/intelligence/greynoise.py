from app.intelligence.base import (
    check_rate_limit,
    get_cached_intel,
    get_provider_credentials,
    make_result,
    safe_api_get,
    save_cached_intel,
)


def query_greynoise(ip_address: str) -> dict:
    """Query GreyNoise Community API for internet scanner vs targeted threat context."""
    provider = "greynoise"
    ready, api_key, rpm, _ = get_provider_credentials(provider)
    if not ready:
        return make_result(
            "GreyNoise",
            "not_configured",
            "API key missing or disabled. Configure GreyNoise in API Configuration.",
        )

    cached = get_cached_intel(provider, "ip", ip_address)
    if cached:
        return cached

    if not check_rate_limit(provider, rpm):
        return make_result("GreyNoise", "rate_limited", "Local RPM rate limit reached; retry shortly.")

    code, data, err = safe_api_get(
        f"https://api.greynoise.io/v3/community/{ip_address}",
        headers={"key": api_key, "Accept": "application/json"},
    )
    if code == 404:
        res = make_result("GreyNoise", "not_found", "IP not observed scanning internet-wide.", reputation="Clean")
        save_cached_intel(provider, "ip", ip_address, "not_found", res)
        return res
    if code != 200 or not data:
        return make_result("GreyNoise", "rate_limited" if code == 429 else "error", err)

    classification = (data.get("classification") or "unknown").lower()
    noise = bool(data.get("noise"))
    riot = bool(data.get("riot"))

    if classification == "malicious":
        rep = "Malicious"
    elif noise and not riot:
        rep = "Suspicious"
    else:
        rep = "Clean"

    summary = f"Classification: {classification.title()} (Noise: {noise}, RIOT: {riot})"
    res = make_result(
        "GreyNoise",
        "ok",
        summary,
        malicious_count=1 if rep == "Malicious" else 0,
        total_engines=1,
        reputation=rep,
        details={
            "classification": classification,
            "noise": noise,
            "riot": riot,
            "name": data.get("name"),
            "last_seen": data.get("last_seen"),
        },
    )
    save_cached_intel(provider, "ip", ip_address, "ok", res)
    return res
