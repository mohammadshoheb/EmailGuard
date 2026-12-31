from app.intelligence.abuseipdb import query_abuseipdb
from app.intelligence.alienvault_otx import query_otx
from app.intelligence.greynoise import query_greynoise
from app.intelligence.shodan_client import query_shodan
from app.intelligence.urlscan import query_urlscan
from app.intelligence.virustotal import query_virustotal


def enrich_indicator(ioc_type: str, ioc_value: str) -> dict:
    """
    Query all relevant Threat Intelligence providers for an indicator.
    Strictly distinguishes 'not_configured'/'error'/'unavailable' from 'Clean'.
    """
    results: list[dict] = []

    if ioc_type == "ip":
        results.append(query_virustotal("ip", ioc_value))
        results.append(query_abuseipdb(ioc_value))
        results.append(query_greynoise(ioc_value))
        results.append(query_shodan(ioc_value))
        results.append(query_otx("ip", ioc_value))
    elif ioc_type == "domain":
        results.append(query_virustotal("domain", ioc_value))
        results.append(query_urlscan("domain", ioc_value))
        results.append(query_otx("domain", ioc_value))
    elif ioc_type == "url":
        results.append(query_virustotal("url", ioc_value))
        results.append(query_urlscan("url", ioc_value))
        results.append(query_otx("url", ioc_value))
    elif ioc_type == "hash":
        results.append(query_virustotal("hash", ioc_value))
        results.append(query_otx("hash", ioc_value))

    malicious_hits = 0
    suspicious_hits = 0
    clean_hits = 0
    total_mal_engines = 0
    total_engines = 0
    configured_sources = 0

    signals: list[dict] = []
    by_name: dict[str, dict] = {}

    for res in results:
        by_name[res["provider"]] = res
        if res["status"] == "ok":
            configured_sources += 1
            total_mal_engines += int(res.get("malicious_count", 0))
            total_engines += max(1, int(res.get("total_engines", 0))) if res.get("total_engines") else 0

        rep = res.get("reputation", "Unavailable")
        if rep == "Malicious":
            malicious_hits += 1
            signals.append(
                {
                    "rule": f"{res['provider']} Malicious Verdict",
                    "points": 35,
                    "severity": "Critical",
                    "detail": f"{res['provider']} reported {ioc_type.upper()} '{ioc_value}': {res['summary']}",
                    "category": "Malware" if ioc_type == "hash" else "Phishing",
                }
            )
        elif rep == "Suspicious":
            suspicious_hits += 1
            signals.append(
                {
                    "rule": f"{res['provider']} Suspicious Verdict",
                    "points": 18,
                    "severity": "Medium",
                    "detail": f"{res['provider']} flagged {ioc_type.upper()} '{ioc_value}': {res['summary']}",
                    "category": "Suspicious",
                }
            )
        elif rep == "Clean":
            clean_hits += 1

    if malicious_hits > 0:
        overall_rep = "Malicious"
    elif suspicious_hits > 0:
        overall_rep = "Suspicious"
    elif clean_hits > 0 and configured_sources > 0:
        overall_rep = "Clean"
    else:
        overall_rep = "Unknown"

    def _card_label(name: str) -> str:
        r = by_name.get(name)
        if not r:
            return "Not Applicable"
        if r["status"] == "not_configured":
            return "Not Configured"
        return r["summary"]

    summary_card = {
        "virustotal": _card_label("VirusTotal"),
        "abuseipdb": _card_label("AbuseIPDB") if ioc_type == "ip" else "Not Applicable",
        "urlscan_otx": (
            _card_label("URLScan.io")
            if ioc_type in ("domain", "url")
            else _card_label("AlienVault OTX")
        ),
        "reputation": overall_rep if configured_sources > 0 else "Unavailable (Configure API Keys)",
    }

    return {
        "overall_reputation": overall_rep,
        "malicious_count": total_mal_engines,
        "total_engines": total_engines,
        "configured_sources": configured_sources,
        "providers": results,
        "summary_card": summary_card,
        "signals": signals,
    }
