import ipaddress
import re
from urllib.parse import parse_qs, urlparse

from app.analyzers.ioc_extractor import extract_registered_domain

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "work", "zip",
    "mov", "buzz", "rest", "icu", "monster", "support", "surf", "cam", "cfd",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc",
}

PHISHING_KEYWORDS = {
    "login", "signin", "verify", "update", "suspend", "suspended", "secure",
    "account", "password", "credential", "webmail", "office365", "microsoft",
    "paypal", "invoice", "billing", "reset", "unlock", "confirm", "auth",
}

REDIRECT_PARAM_KEYS = {"url", "redirect", "next", "target", "dest", "destination", "redir", "goto", "return"}


def analyze_url_static(url: str, anchor_text: str = "") -> dict:
    """
    Analyze a URL strictly via static structural parsing (never connects to the URL).
    """
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    scheme = (parsed.scheme or "").lower()
    path = parsed.path or "/"
    query_params = parse_qs(parsed.query)
    reg_domain = extract_registered_domain(host)
    tld = host.rsplit(".", 1)[-1] if "." in host else ""

    flags: list[str] = []
    signals: list[dict] = []

    is_ip_host = False
    try:
        ipaddress.ip_address(host)
        is_ip_host = True
    except ValueError:
        pass

    if is_ip_host:
        flags.append("IP Literal Host")
        signals.append(
            {
                "rule": "URL Uses Raw IP Address",
                "points": 30,
                "severity": "High",
                "detail": f"URL connects directly to IP '{host}' instead of a domain name.",
                "category": "Phishing",
            }
        )

    if "@" in (parsed.netloc or ""):
        flags.append("Credential '@' Obfuscation")
        signals.append(
            {
                "rule": "URL '@' Authority Obfuscation",
                "points": 35,
                "severity": "High",
                "detail": "URL contains '@' in authority section to obscure destination host.",
                "category": "Phishing",
            }
        )

    if "xn--" in host:
        flags.append("Punycode / IDN Homograph")
        signals.append(
            {
                "rule": "Punycode Homograph Domain",
                "points": 25,
                "severity": "High",
                "detail": f"Domain '{host}' contains 'xn--' internationalized encoding.",
                "category": "Phishing",
            }
        )

    if tld in SUSPICIOUS_TLDS:
        flags.append(f"High-Risk TLD (.{tld})")
        signals.append(
            {
                "rule": "Suspicious Top-Level Domain",
                "points": 20,
                "severity": "Medium",
                "detail": f"Domain '{host}' uses frequently abused '.{tld}' TLD.",
                "category": "Phishing",
            }
        )

    if reg_domain in URL_SHORTENERS or host in URL_SHORTENERS:
        flags.append("URL Shortener")
        signals.append(
            {
                "rule": "Obfuscated Shortener Link",
                "points": 18,
                "severity": "Medium",
                "detail": f"URL relies on shortener service '{host}' hiding true destination.",
                "category": "Phishing",
            }
        )

    lower_full = f"{host}{path}?{parsed.query}".lower()
    matched_kw = [kw for kw in PHISHING_KEYWORDS if kw in lower_full]
    if matched_kw:
        flags.append(f"Phishing Keywords ({', '.join(matched_kw[:3])})")
        signals.append(
            {
                "rule": "Phishing Lure Keywords in URL",
                "points": 18 if len(matched_kw) >= 2 else 12,
                "severity": "Medium",
                "detail": f"URL contains credential/urgency terms: {', '.join(matched_kw[:5])}.",
                "category": "Phishing",
            }
        )

    if scheme == "http" and matched_kw:
        flags.append("Unencrypted HTTP Login/Verify Link")
        signals.append(
            {
                "rule": "Insecure HTTP Phishing Pattern",
                "points": 15,
                "severity": "Medium",
                "detail": "Sensitive login/verify keywords served over plaintext HTTP.",
                "category": "Phishing",
            }
        )

    redirect_hits = []
    for k, vals in query_params.items():
        if k.lower() in REDIRECT_PARAM_KEYS:
            redirect_hits.append(f"{k}={vals[0][:80]}")
    if redirect_hits:
        flags.append("Open Redirect Parameter")
        signals.append(
            {
                "rule": "Redirect Parameter Detected",
                "points": 15,
                "severity": "Medium",
                "detail": f"Query carries redirect parameter ({redirect_hits[0]}).",
                "category": "Phishing",
            }
        )

    if host.count(".") >= 3 and not is_ip_host:
        flags.append("Excessive Subdomains")
        signals.append(
            {
                "rule": "Deep Subdomain Nesting",
                "points": 10,
                "severity": "Low",
                "detail": f"Hostname '{host}' has {host.count('.')} dot levels.",
                "category": "Phishing",
            }
        )

    # Check HTML anchor-text deception (e.g. visible text says https://microsoft.com but href goes elsewhere)
    if anchor_text:
        m = re.search(r"https?://([a-zA-Z0-9.-]+)", anchor_text)
        if m:
            shown_host = m.group(1).lower()
            if extract_registered_domain(shown_host) != reg_domain:
                flags.append(f"Anchor Text Mismatch (shows {shown_host})")
                signals.append(
                    {
                        "rule": "HTML Link Text Mismatch",
                        "points": 30,
                        "severity": "High",
                        "detail": f"Displayed link '{shown_host}' differs from target domain '{host}'.",
                        "category": "Phishing",
                    }
                )

    reputation = "Suspicious" if flags else "Clean"
    return {
        "url": url,
        "scheme": scheme,
        "host": host,
        "domain": reg_domain or host,
        "is_ip_host": is_ip_host,
        "path": path,
        "query_params": {k: v[0] if v else "" for k, v in query_params.items()},
        "redirect_hints": redirect_hits,
        "flags": flags,
        "reputation": reputation,
        "signals": signals,
    }
