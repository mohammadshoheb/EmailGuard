import ipaddress
import socket

import requests


def analyze_ip(ip_str: str, include_network: bool = True) -> dict:
    """Analyze an IPv4/IPv6 address with PTR lookup and public geo/ASN metadata."""
    ip_obj = ipaddress.ip_address(ip_str)
    is_public = ip_obj.is_global
    version = f"IPv{ip_obj.version}"

    ptr_host = "Unavailable"
    if include_network:
        try:
            ptr_host, _, _ = socket.gethostbyaddr(str(ip_obj))
        except Exception:
            ptr_host = "None"

    geo = {
        "available": False,
        "country": "Unknown",
        "city": "Unknown",
        "isp": "Unknown",
        "org": "Unknown",
        "asn": "Unknown",
    }

    if include_network and is_public:
        try:
            resp = requests.get(f"https://ipwho.is/{ip_obj}", timeout=4.5)
            if resp.status_code == 200:
                payload = resp.json()
                if payload.get("success", True):
                    conn = payload.get("connection") or {}
                    geo = {
                        "available": True,
                        "country": payload.get("country") or "Unknown",
                        "city": payload.get("city") or "Unknown",
                        "isp": conn.get("isp") or "Unknown",
                        "org": conn.get("org") or "Unknown",
                        "asn": f"AS{conn.get('asn')}" if conn.get("asn") else "Unknown",
                    }
        except Exception:
            pass

    signals: list[dict] = []
    if not is_public:
        signals.append(
            {
                "rule": "Non-Public / Reserved IP Range",
                "points": 5,
                "severity": "Low",
                "detail": f"{ip_obj} falls within private/reserved address space.",
                "category": "Informational",
            }
        )

    return {
        "ip": str(ip_obj),
        "version": version,
        "is_public": is_public,
        "is_private": ip_obj.is_private,
        "ptr": ptr_host,
        "geo": geo,
        "signals": signals,
    }
