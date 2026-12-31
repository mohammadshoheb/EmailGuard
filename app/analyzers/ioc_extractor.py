import ipaddress
import re
from urllib.parse import urlparse

import tldextract

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")
_URL_RE = re.compile(r"https?://[^\s<>'\"\]\)`]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_DOMAIN_CANDIDATE_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b"
)

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None)


def extract_registered_domain(host: str) -> str:
    """Return registrable domain (e.g. 'sub.example.co.uk' -> 'example.co.uk')."""
    if not host:
        return ""
    ext = _TLD_EXTRACTOR(host.lower().strip("."))
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return host.lower().strip(".")


def _is_valid_ip(candidate: str) -> bool:
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def extract_iocs_from_text(text: str, extra_urls: list[str] | None = None, extra_hashes: list[str] | None = None) -> dict[str, list[str]]:
    """Extract and deduplicate IPv4/IPv6, domains, URLs, emails, and file hashes from text."""
    blob = text or ""

    urls_seen: dict[str, None] = {}
    for raw_url in list(extra_urls or []) + list(_URL_RE.findall(blob)):
        cleaned = raw_url.rstrip(".,;:!?)>\"'")
        if cleaned:
            urls_seen[cleaned] = None

    emails_seen: dict[str, None] = {}
    for em in _EMAIL_RE.findall(blob):
        emails_seen[em.lower()] = None

    ips_seen: dict[str, None] = {}
    for ip_str in _IPV4_RE.findall(blob) + _IPV6_RE.findall(blob):
        if _is_valid_ip(ip_str):
            ips_seen[str(ipaddress.ip_address(ip_str))] = None

    domains_seen: dict[str, None] = {}
    for u in urls_seen:
        parsed = urlparse(u)
        if parsed.hostname and not _is_valid_ip(parsed.hostname):
            domains_seen[parsed.hostname.lower()] = None

    for em in emails_seen:
        dom = em.split("@", 1)[1]
        if dom:
            domains_seen[dom.lower()] = None

    for dom in _DOMAIN_CANDIDATE_RE.findall(blob):
        low = dom.lower()
        # Skip obvious file extensions like invoice.zip or document.pdf if not real TLDs
        ext = _TLD_EXTRACTOR(low)
        if ext.domain and ext.suffix and low not in ("e.g", "i.e"):
            domains_seen[low] = None

    hashes_seen: dict[str, None] = {}
    for h in list(extra_hashes or []):
        if h:
            hashes_seen[h.lower()] = None
    for pat in (_SHA256_RE, _SHA1_RE, _MD5_RE):
        for match in pat.findall(blob):
            low = match.lower()
            # Skip sub-slices of already collected longer hashes
            if not any(low in existing and low != existing for existing in hashes_seen):
                hashes_seen[low] = None

    return {
        "ip": list(ips_seen.keys()),
        "domain": list(domains_seen.keys()),
        "url": list(urls_seen.keys()),
        "email": list(emails_seen.keys()),
        "hash": list(hashes_seen.keys()),
    }
