from datetime import datetime, timezone
import socket
import ssl

import dns.exception
import dns.resolver
import whois

from app.analyzers.url_analyzer import PHISHING_KEYWORDS, SUSPICIOUS_TLDS


def _query_dns_records(domain: str) -> dict:
    """Query standard DNS record types safely with bounded timeouts."""
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = 3.0
    resolver.lifetime = 4.0

    records: dict[str, list[str]] = {}
    for rtype in ("A", "AAAA", "MX", "TXT", "NS", "CNAME"):
        try:
            ans = resolver.resolve(domain, rtype)
            records[rtype] = [r.to_text().strip('"') for r in ans]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
            records[rtype] = []
        except Exception:
            records[rtype] = []

    spf_records = [t for t in records.get("TXT", []) if t.lower().startswith("v=spf1")]

    dmarc_records: list[str] = []
    try:
        ans = resolver.resolve(f"_dmarc.{domain}", "TXT")
        dmarc_records = [r.to_text().strip('"') for r in ans if "v=dmarc1" in r.to_text().lower()]
    except Exception:
        dmarc_records = []

    return {
        "records": records,
        "spf": spf_records,
        "dmarc": dmarc_records,
    }


def _normalize_dt(val) -> datetime | None:
    if isinstance(val, list) and val:
        val = val[0]
    if isinstance(val, datetime):
        if val.tzinfo is None:
            return val.replace(tzinfo=timezone.utc)
        return val
    return None


def _query_whois(domain: str) -> dict:
    """Perform WHOIS lookup and compute domain age safely."""
    try:
        w = whois.whois(domain)
        created = _normalize_dt(getattr(w, "creation_date", None))
        expires = _normalize_dt(getattr(w, "expiration_date", None))
        updated = _normalize_dt(getattr(w, "updated_date", None))
        ns = getattr(w, "name_servers", None) or []
        if isinstance(ns, str):
            ns = [ns]
        age_days = (datetime.now(timezone.utc) - created).days if created else None
        return {
            "available": True,
            "registrar": getattr(w, "registrar", None) or "Unknown",
            "creation_date": created.strftime("%Y-%m-%d") if created else "Unknown",
            "expiration_date": expires.strftime("%Y-%m-%d") if expires else "Unknown",
            "updated_date": updated.strftime("%Y-%m-%d") if updated else "Unknown",
            "name_servers": sorted({str(n).lower() for n in ns if n}),
            "age_days": age_days,
        }
    except Exception as exc:
        return {
            "available": False,
            "error": str(exc),
            "registrar": "Unavailable",
            "creation_date": "Unavailable",
            "expiration_date": "Unavailable",
            "name_servers": [],
            "age_days": None,
        }


def _inspect_ssl_certificate(domain: str) -> dict:
    """Inspect X.509 SSL/TLS certificate metadata on port 443 safely."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=3.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return {"available": False, "error": "No certificate presented"}
                issuer = dict(x[0] for x in cert.get("issuer", []))
                subject = dict(x[0] for x in cert.get("subject", []))
                san = [val for typ, val in cert.get("subjectAltName", []) if typ == "DNS"]
                return {
                    "available": True,
                    "subject_cn": subject.get("commonName", domain),
                    "issuer_org": issuer.get("organizationName", issuer.get("commonName", "Unknown")),
                    "valid_from": cert.get("notBefore", "Unknown"),
                    "valid_to": cert.get("notAfter", "Unknown"),
                    "san_count": len(san),
                    "sans": san[:15],
                    "tls_version": ssock.version() or "TLS",
                }
    except Exception as exc:
        return {"available": False, "error": str(exc)}


def analyze_domain(domain: str, include_network: bool = True) -> dict:
    """Run DNS, WHOIS, SSL/TLS, and domain heuristic inspection."""
    dns_data = _query_dns_records(domain) if include_network else {"records": {}, "spf": [], "dmarc": []}
    whois_data = _query_whois(domain) if include_network else {"available": False, "age_days": None, "name_servers": []}
    ssl_data = _inspect_ssl_certificate(domain) if include_network else {"available": False}

    signals: list[dict] = []
    tld = domain.rsplit(".", 1)[-1] if "." in domain else ""

    if tld in SUSPICIOUS_TLDS:
        signals.append(
            {
                "rule": f"High-Risk TLD (.{tld})",
                "points": 20,
                "severity": "Medium",
                "detail": f"Domain '{domain}' uses frequently abused '.{tld}' TLD.",
                "category": "Phishing",
            }
        )

    if "xn--" in domain:
        signals.append(
            {
                "rule": "Punycode Homograph Domain",
                "points": 25,
                "severity": "High",
                "detail": "Domain uses IDN Punycode encoding.",
                "category": "Phishing",
            }
        )

    matched_kw = [kw for kw in PHISHING_KEYWORDS if kw in domain]
    if matched_kw:
        signals.append(
            {
                "rule": "Phishing / Brand Lure Keywords in Domain",
                "points": 18,
                "severity": "Medium",
                "detail": f"Domain contains terms often seen in impersonation: {', '.join(matched_kw[:4])}.",
                "category": "Phishing",
            }
        )

    age_days = whois_data.get("age_days")
    if age_days is not None and age_days < 30:
        signals.append(
            {
                "rule": "Newly Registered Domain (< 30 days)",
                "points": 30,
                "severity": "High",
                "detail": f"Domain created only {age_days} day(s) ago.",
                "category": "Phishing",
            }
        )
    elif age_days is not None and age_days < 90:
        signals.append(
            {
                "rule": "Young Domain (< 90 days)",
                "points": 15,
                "severity": "Medium",
                "detail": f"Domain age is {age_days} days.",
                "category": "Suspicious",
            }
        )

    if include_network:
        if not dns_data.get("spf"):
            signals.append(
                {
                    "rule": "Missing SPF Policy",
                    "points": 8,
                    "severity": "Low",
                    "detail": "No v=spf1 TXT record published for domain.",
                    "category": "Spoofing",
                }
            )
        if not dns_data.get("dmarc"):
            signals.append(
                {
                    "rule": "Missing DMARC Policy",
                    "points": 8,
                    "severity": "Low",
                    "detail": "No _dmarc TXT policy record published.",
                    "category": "Spoofing",
                }
            )

    return {
        "domain": domain,
        "dns": dns_data,
        "whois": whois_data,
        "ssl": ssl_data,
        "signals": signals,
    }
