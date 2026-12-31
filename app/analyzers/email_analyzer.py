from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
import io
import ipaddress
import re

from bs4 import BeautifulSoup
import extract_msg

from app.analyzers.file_analyzer import analyze_file_bytes
from app.analyzers.ioc_extractor import extract_iocs_from_text, extract_registered_domain
from app.analyzers.url_analyzer import analyze_url_static

_IP_IN_HEADER_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
_AUTH_TOKEN_RE = {
    "spf": re.compile(r"\bspf=([a-zA-Z0-9_-]+)", re.IGNORECASE),
    "dkim": re.compile(r"\bdkim=([a-zA-Z0-9_-]+)", re.IGNORECASE),
    "dmarc": re.compile(r"\bdmarc=([a-zA-Z0-9_-]+)", re.IGNORECASE),
}
_SOCIAL_URGENCY_RE = re.compile(
    r"\b(urgent|suspended|verify your account|immediate action|password expires|wire transfer|overdue invoice|locked|unusual sign-in)\b",
    re.IGNORECASE,
)


def _normalize_auth_result(raw_val: str | None, fallback: str = "Missing") -> str:
    if not raw_val:
        return fallback
    low = raw_val.lower()
    if low == "pass":
        return "Pass"
    if low in ("fail", "hardfail", "permerror"):
        return "Fail"
    if low in ("softfail", "temperror"):
        return "SoftFail"
    if low in ("neutral", "none"):
        return low.title()
    return raw_val.title()


def _extract_originating_ip(headers_list: list[tuple[str, str]], received_headers: list[str]) -> str:
    """Identify earliest public originating IP from X-Originating-IP or Received hops."""
    for name, val in headers_list:
        if name.lower() in ("x-originating-ip", "x-sender-ip", "x-real-ip"):
            m = _IP_IN_HEADER_RE.search(val or "")
            if m:
                return m.group(0)

    # Received headers are top-most newest; earliest sender hop is at the bottom
    for hop in reversed(received_headers):
        for candidate in _IP_IN_HEADER_RE.findall(hop or ""):
            try:
                ip_obj = ipaddress.ip_address(candidate)
                if ip_obj.is_global:
                    return str(ip_obj)
            except ValueError:
                continue
    for hop in reversed(received_headers):
        m = _IP_IN_HEADER_RE.search(hop or "")
        if m:
            return m.group(0)
    return ""


def _parse_received_hops(received_headers: list[str]) -> list[dict]:
    """Parse chronological mail routing hops from Received headers."""
    hops = []
    for idx, raw in enumerate(reversed(received_headers), start=1):
        clean = " ".join((raw or "").split())
        from_match = re.search(r"\bfrom\s+([^\s(]+)", clean, re.IGNORECASE)
        by_match = re.search(r"\bby\s+([^\s(;]+)", clean, re.IGNORECASE)
        ip_match = _IP_IN_HEADER_RE.search(clean)
        hops.append(
            {
                "hop": idx,
                "from_host": from_match.group(1) if from_match else "Unknown",
                "by_host": by_match.group(1) if by_match else "Unknown",
                "ip": ip_match.group(0) if ip_match else "—",
                "raw": clean[:300],
            }
        )
    return hops


def _extract_email_parts_eml(raw_bytes: bytes) -> dict:
    """Parse RFC 5322 .eml bytes using Python's safe email policy."""
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    headers_list = [(k, str(v)) for k, v in msg.items()]
    received_headers = [str(v) for v in msg.get_all("Received", [])]

    text_chunks: list[str] = []
    html_chunks: list[str] = []
    attachments: list[dict] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = str(part.get_content_disposition() or "").lower()
            fname = part.get_filename()
            ctype = (part.get_content_type() or "application/octet-stream").lower()
            payload = part.get_payload(decode=True) or b""

            if fname or disp == "attachment":
                att_info = analyze_file_bytes(fname or "attachment.bin", payload, ctype)
                attachments.append(att_info)
            elif ctype == "text/plain":
                charset = part.get_content_charset() or "utf-8"
                text_chunks.append(payload.decode(charset, errors="replace"))
            elif ctype == "text/html":
                charset = part.get_content_charset() or "utf-8"
                html_chunks.append(payload.decode(charset, errors="replace"))
    else:
        ctype = (msg.get_content_type() or "text/plain").lower()
        payload = msg.get_payload(decode=True) or b""
        charset = msg.get_content_charset() or "utf-8"
        decoded = payload.decode(charset, errors="replace")
        if ctype == "text/html":
            html_chunks.append(decoded)
        else:
            text_chunks.append(decoded)

    return {
        "from_raw": str(msg.get("From") or ""),
        "to_raw": str(msg.get("To") or ""),
        "cc_raw": str(msg.get("Cc") or ""),
        "subject": str(msg.get("Subject") or "(No Subject)"),
        "reply_to_raw": str(msg.get("Reply-To") or ""),
        "return_path_raw": str(msg.get("Return-Path") or ""),
        "message_id": str(msg.get("Message-ID") or ""),
        "date": str(msg.get("Date") or ""),
        "auth_results": " | ".join(str(v) for v in msg.get_all("Authentication-Results", [])),
        "received_spf": " | ".join(str(v) for v in msg.get_all("Received-SPF", [])),
        "has_dkim_sig": bool(msg.get("DKIM-Signature")),
        "headers_list": headers_list,
        "received_headers": received_headers,
        "text_body": "\n".join(text_chunks),
        "html_body": "\n".join(html_chunks),
        "attachments": attachments,
        "raw_preview": raw_bytes[:24000].decode("utf-8", errors="replace"),
    }


def _extract_email_parts_msg(raw_bytes: bytes) -> dict:
    """Parse Microsoft Outlook .msg file safely via extract_msg."""
    msg = extract_msg.Message(io.BytesIO(raw_bytes))
    try:
        header_dict = dict(msg.header or {})
        headers_list = [(str(k), str(v)) for k, v in header_dict.items()]
        rec_raw = header_dict.get("Received", "")
        received_headers = rec_raw if isinstance(rec_raw, list) else ([str(rec_raw)] if rec_raw else [])

        attachments: list[dict] = []
        for att in getattr(msg, "attachments", []) or []:
            data = getattr(att, "data", b"") or b""
            if isinstance(data, str):
                data = data.encode("utf-8", errors="replace")
            if isinstance(data, bytes):
                name = getattr(att, "longFilename", None) or getattr(att, "shortFilename", None) or "attachment.bin"
                attachments.append(analyze_file_bytes(name, data))

        html_body = msg.htmlBody.decode("utf-8", errors="replace") if isinstance(msg.htmlBody, bytes) else (msg.htmlBody or "")
        text_body = msg.body or ""

        raw_hdr_lines = [f"{k}: {v}" for k, v in headers_list]
        raw_preview = "\n".join(raw_hdr_lines[:60]) + "\n\n" + text_body[:8000]

        return {
            "from_raw": str(msg.sender or header_dict.get("From", "")),
            "to_raw": str(msg.to or header_dict.get("To", "")),
            "cc_raw": str(msg.cc or header_dict.get("Cc", "")),
            "subject": str(msg.subject or "(No Subject)"),
            "reply_to_raw": str(header_dict.get("Reply-To", "")),
            "return_path_raw": str(header_dict.get("Return-Path", "")),
            "message_id": str(msg.messageId or header_dict.get("Message-ID", "")),
            "date": str(msg.date or header_dict.get("Date", "")),
            "auth_results": str(header_dict.get("Authentication-Results", "")),
            "received_spf": str(header_dict.get("Received-SPF", "")),
            "has_dkim_sig": "DKIM-Signature" in header_dict,
            "headers_list": headers_list,
            "received_headers": received_headers,
            "text_body": text_body,
            "html_body": html_body,
            "attachments": attachments,
            "raw_preview": raw_preview,
        }
    finally:
        msg.close()


def analyze_email_bytes(filename: str, raw_bytes: bytes) -> dict:
    """Perform comprehensive static email forensics, URL, attachment, and IOC analysis."""
    ext = (filename or "").rsplit(".", 1)[-1].lower()
    parsed = _extract_email_parts_msg(raw_bytes) if ext == "msg" else _extract_email_parts_eml(raw_bytes)

    from_display, from_addr = parseaddr(parsed["from_raw"])
    _, reply_to_addr = parseaddr(parsed["reply_to_raw"])
    _, return_path_addr = parseaddr(parsed["return_path_raw"])

    from_domain = from_addr.split("@", 1)[1].lower() if "@" in from_addr else ""
    reply_domain = reply_to_addr.split("@", 1)[1].lower() if "@" in reply_to_addr else ""
    rp_domain = return_path_addr.split("@", 1)[1].lower() if "@" in return_path_addr else ""

    from_reg = extract_registered_domain(from_domain)
    reply_reg = extract_registered_domain(reply_domain)
    rp_reg = extract_registered_domain(rp_domain)

    # Authentication headers evaluation
    auth_blob = f"{parsed['auth_results']} {parsed['received_spf']}"
    spf_match = _AUTH_TOKEN_RE["spf"].search(auth_blob)
    dkim_match = _AUTH_TOKEN_RE["dkim"].search(auth_blob)
    dmarc_match = _AUTH_TOKEN_RE["dmarc"].search(auth_blob)

    spf_status = _normalize_auth_result(spf_match.group(1) if spf_match else None)
    dkim_status = _normalize_auth_result(
        dkim_match.group(1) if dkim_match else ("Present (Unverified)" if parsed["has_dkim_sig"] else None)
    )
    dmarc_status = _normalize_auth_result(dmarc_match.group(1) if dmarc_match else None)

    domain_mismatch = bool(from_reg and rp_reg and from_reg != rp_reg)
    reply_to_mismatch = bool(from_reg and reply_reg and from_reg != reply_reg)

    # Display name spoofing (e.g. "Microsoft Support <attacker@evil.xyz>" or "PayPal <evil@domain.com>")
    display_spoofing = False
    if "@" in from_display and from_display.lower() != from_addr.lower():
        _, embedded = parseaddr(from_display)
        if embedded and "@" in embedded and extract_registered_domain(embedded.split("@", 1)[1]) != from_reg:
            display_spoofing = True

    originating_ip = _extract_originating_ip(parsed["headers_list"], parsed["received_headers"])
    hops = _parse_received_hops(parsed["received_headers"])

    # Extract URLs from HTML anchors & plain text
    html_anchors: dict[str, str] = {}
    html_plain_text = ""
    if parsed["html_body"]:
        soup = BeautifulSoup(parsed["html_body"], "html.parser")
        html_plain_text = soup.get_text(" ", strip=True)
        for tag in soup.find_all(["a", "form"]):
            href = tag.get("href") or tag.get("action") or ""
            if href.lower().startswith(("http://", "https://")):
                html_anchors[href.strip()] = tag.get_text(" ", strip=True)

    combined_text = f"{parsed['text_body']}\n{html_plain_text}"
    iocs = extract_iocs_from_text(
        f"{combined_text}\n" + "\n".join(v for _, v in parsed["headers_list"]),
        extra_urls=list(html_anchors.keys()),
        extra_hashes=[a["hashes"]["sha256"] for a in parsed["attachments"]],
    )
    if originating_ip and originating_ip not in iocs["ip"]:
        iocs["ip"].insert(0, originating_ip)
    if from_addr and from_addr.lower() not in iocs["email"]:
        iocs["email"].insert(0, from_addr.lower())

    # Analyze URLs statically
    url_items: list[dict] = []
    signals: list[dict] = []
    suspicious_urls = 0
    suspicious_domains_set: set[str] = set()

    for url in iocs["url"]:
        u_res = analyze_url_static(url, anchor_text=html_anchors.get(url, ""))
        if u_res["flags"]:
            suspicious_urls += 1
            if u_res["domain"]:
                suspicious_domains_set.add(u_res["domain"])
            signals.extend(u_res["signals"])
        url_items.append(u_res)

    # Header & Auth Risk Signals
    if spf_status in ("Fail", "SoftFail"):
        signals.append(
            {
                "rule": f"SPF {spf_status}",
                "points": 25 if spf_status == "Fail" else 15,
                "severity": "High" if spf_status == "Fail" else "Medium",
                "detail": f"Sender Policy Framework check returned {spf_status}.",
                "category": "Spoofing",
            }
        )
    if dkim_status == "Fail":
        signals.append(
            {
                "rule": "DKIM Verification Failed",
                "points": 20,
                "severity": "High",
                "detail": "DKIM cryptographic signature failed verification.",
                "category": "Spoofing",
            }
        )
    if dmarc_status == "Fail":
        signals.append(
            {
                "rule": "DMARC Policy Failure",
                "points": 25,
                "severity": "High",
                "detail": "Message failed DMARC alignment/authentication policy.",
                "category": "Phishing",
            }
        )
    if domain_mismatch:
        signals.append(
            {
                "rule": "From vs Return-Path Domain Mismatch",
                "points": 22,
                "severity": "High",
                "detail": f"Visible From domain '{from_domain}' differs from Return-Path '{rp_domain}'.",
                "category": "Phishing",
            }
        )
    if reply_to_mismatch:
        signals.append(
            {
                "rule": "From vs Reply-To Domain Mismatch",
                "points": 20,
                "severity": "High",
                "detail": f"Replies redirect to '{reply_domain}' instead of '{from_domain}'.",
                "category": "Phishing",
            }
        )
    if display_spoofing:
        signals.append(
            {
                "rule": "Display Name Brand/Address Spoofing",
                "points": 25,
                "severity": "High",
                "detail": f"Display name '{from_display}' impersonates a different address than '{from_addr}'.",
                "category": "Phishing",
            }
        )

    # Attachment Risk Signals
    for att in parsed["attachments"]:
        signals.extend(att.get("signals", []))

    # Social Engineering Urgency Check
    urgency_hits = _SOCIAL_URGENCY_RE.findall(f"{parsed['subject']} {combined_text[:3000]}")
    if urgency_hits:
        unique_hits = sorted({h.lower() for h in urgency_hits})
        signals.append(
            {
                "rule": "Social Engineering / Urgency Language",
                "points": 12,
                "severity": "Medium",
                "detail": f"Urgency lure phrases detected: {', '.join(unique_hits[:4])}.",
                "category": "Phishing",
            }
        )

    header_analysis = {
        "spf": spf_status,
        "dkim": dkim_status,
        "dmarc": dmarc_status,
        "from_address": from_addr or parsed["from_raw"],
        "from_domain": from_domain or "—",
        "reply_to": parsed["reply_to_raw"] or "—",
        "return_path": parsed["return_path_raw"] or "—",
        "message_id": parsed["message_id"] or "—",
        "originating_ip": originating_ip or "Not Identified",
        "domain_mismatch": domain_mismatch or reply_to_mismatch,
        "spoofing_detected": display_spoofing or domain_mismatch or reply_to_mismatch,
        "hop_count": len(hops),
        "routing_hops": hops,
    }

    suspicious_urls_list = [u["url"] for u in url_items if u["flags"]]
    example_url = suspicious_urls_list[0] if suspicious_urls_list else (url_items[0]["url"] if url_items else "")

    url_analysis = {
        "total_count": len(url_items),
        "suspicious_count": suspicious_urls,
        "malicious_domains": len(suspicious_domains_set),
        "example_url": example_url,
        "alert_note": (
            f"{suspicious_urls} suspicious URL(s) flagged via static heuristics."
            if suspicious_urls
            else "No suspicious URL patterns detected."
        ),
        "items": url_items,
    }

    return {
        "subject": parsed["subject"],
        "email_details": {
            "subject": parsed["subject"],
            "from": parsed["from_raw"] or "—",
            "to": parsed["to_raw"] or "—",
            "cc": parsed["cc_raw"] or "—",
            "date": parsed["date"] or "—",
        },
        "header_analysis": header_analysis,
        "url_analysis": url_analysis,
        "attachments": parsed["attachments"],
        "iocs": iocs,
        "ioc_summary": {
            "ip": ", ".join(iocs["ip"][:2]) or "None",
            "domain": ", ".join(iocs["domain"][:2]) or "None",
            "url": iocs["url"][0] if iocs["url"] else "None",
            "hash": (iocs["hash"][0][:10] + "..." + iocs["hash"][0][-4:]) if iocs["hash"] else "None",
        },
        "signals": signals,
        "raw_preview": parsed["raw_preview"],
    }
