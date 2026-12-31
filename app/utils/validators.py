import ipaddress
import re
from urllib.parse import urlparse


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-zA-Z0-9-]{1,63}(?<!-)(\.(?!-)[a-zA-Z0-9-]{1,63}(?<!-))+\.?$"
)
_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
_SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


def validate_domain(value: str) -> tuple[bool, str]:
    """Validate and normalize a domain name."""
    candidate = (value or "").strip().lower().rstrip(".")
    if not candidate or len(candidate) > 253:
        return False, ""
    if "://" in candidate or "/" in candidate or "@" in candidate:
        return False, ""
    if not _DOMAIN_RE.match(candidate):
        return False, ""
    return True, candidate


def validate_ip(value: str) -> tuple[bool, str, str]:
    """Validate IPv4 or IPv6 address. Returns (valid, normalized_ip, version_label)."""
    candidate = (value or "").strip()
    try:
        ip_obj = ipaddress.ip_address(candidate)
        return True, str(ip_obj), f"IPv{ip_obj.version}"
    except ValueError:
        return False, "", ""


def validate_url(value: str) -> tuple[bool, str]:
    """Validate an http/https URL safely without fetching it."""
    candidate = (value or "").strip()
    if not candidate or len(candidate) > 2048:
        return False, ""
    if not candidate.lower().startswith(("http://", "https://")):
        candidate = f"http://{candidate}"
    try:
        parsed = urlparse(candidate)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False, ""
        host = parsed.hostname or ""
        if not host:
            return False, ""
        return True, candidate
    except ValueError:
        return False, ""


def identify_hash(value: str) -> tuple[bool, str, str]:
    """Validate MD5, SHA1, or SHA256 hash. Returns (valid, normalized_lower, hash_type)."""
    candidate = (value or "").strip().lower()
    if _MD5_RE.match(candidate):
        return True, candidate, "MD5"
    if _SHA1_RE.match(candidate):
        return True, candidate, "SHA1"
    if _SHA256_RE.match(candidate):
        return True, candidate, "SHA256"
    return False, "", ""
