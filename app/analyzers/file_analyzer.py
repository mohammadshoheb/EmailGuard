import hashlib
import math
import mimetypes
from pathlib import Path
import zipfile

SUSPICIOUS_EXTENSIONS = {
    "exe", "dll", "scr", "pif", "com", "cpl", "msi", "msp", "bat", "cmd",
    "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "jar",
    "iso", "img", "vhd", "vhdx", "lnk", "reg", "docm", "xlsm", "pptm",
    "dotm", "xltm", "slk", "iqy", "chm", "apk", "elf", "sh", "html", "htm", "svg",
}

ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "tar", "gz", "tgz", "cab", "iso", "img"}

MAGIC_SIGNATURES = [
    (b"MZ", "application/x-dosexec", "PE Executable (Windows EXE/DLL)"),
    (b"\x7fELF", "application/x-elf", "ELF Executable (Linux)"),
    (b"%PDF-", "application/pdf", "PDF Document"),
    (b"PK\x03\x04", "application/zip", "ZIP / OOXML Archive"),
    (b"Rar!\x1a\x07", "application/vnd.rar", "RAR Archive"),
    (b"7z\xbc\xaf'\x1c", "application/x-7z-compressed", "7-Zip Archive"),
    (b"\x1f\x8b\x08", "application/gzip", "GZIP Compressed Stream"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/vnd.ms-office", "Microsoft OLE2 Compound File"),
]


def compute_hashes(data: bytes) -> dict[str, str]:
    """Return MD5, SHA1, and SHA256 digests of raw bytes."""
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def shannon_entropy(data: bytes) -> float:
    """Compute byte-level Shannon entropy (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 2)


def detect_magic_type(data: bytes, filename: str, declared_mime: str | None = None) -> tuple[str, str]:
    """Detect file signature from leading magic bytes without executing anything."""
    for sig, mime, label in MAGIC_SIGNATURES:
        if data.startswith(sig):
            return mime, label
    guessed, _ = mimetypes.guess_type(filename)
    mime = declared_mime or guessed or "application/octet-stream"
    return mime, mime


def inspect_zip_members(file_bytes: bytes) -> dict:
    """Safely inspect ZIP central directory metadata without extracting contents."""
    import io

    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
            members = []
            suspicious_inner = []
            for info in zf.infolist()[:100]:
                name = info.filename
                ext = Path(name).suffix.lower().lstrip(".")
                is_bad = ext in SUSPICIOUS_EXTENSIONS
                if is_bad:
                    suspicious_inner.append(name)
                members.append(
                    {
                        "name": name,
                        "size": info.file_size,
                        "compressed_size": info.compress_size,
                        "is_encrypted": bool(info.flag_bits & 0x1),
                        "is_suspicious": is_bad,
                    }
                )
            return {
                "readable": True,
                "member_count": len(zf.infolist()),
                "members": members,
                "suspicious_inner": suspicious_inner,
            }
    except Exception as exc:
        return {"readable": False, "error": str(exc), "member_count": 0, "members": [], "suspicious_inner": []}


def analyze_file_bytes(filename: str, data: bytes, declared_mime: str | None = None) -> dict:
    """Perform safe static analysis on file bytes (never executes files)."""
    clean_name = Path(filename or "unnamed.bin").name
    ext = Path(clean_name).suffix.lower().lstrip(".")
    hashes = compute_hashes(data)
    detected_mime, magic_label = detect_magic_type(data, clean_name, declared_mime)
    entropy = shannon_entropy(data)

    is_archive = ext in ARCHIVE_EXTENSIONS or detected_mime in {
        "application/zip",
        "application/vnd.rar",
        "application/x-7z-compressed",
        "application/gzip",
    }

    risk_notes: list[str] = []
    signals: list[dict] = []

    if ext in SUSPICIOUS_EXTENSIONS:
        risk_notes.append(f"High-risk file extension '.{ext}' commonly used for malware/phishing delivery.")
        pts = 45 if ext in {"exe", "dll", "scr", "hta", "ps1", "vbs", "bat", "cmd", "iso", "lnk"} else 30
        signals.append(
            {
                "rule": f"Suspicious File Extension (.{ext})",
                "points": pts,
                "severity": "High" if pts >= 40 else "Medium",
                "detail": f"File '{clean_name}' uses high-risk extension '.{ext}'.",
                "category": "Malware",
            }
        )

    # Extension vs magic mismatch (e.g., PE executable disguised as PDF/TXT)
    if detected_mime == "application/x-dosexec" and ext not in {"exe", "dll", "scr", "cpl", "sys"}:
        risk_notes.append(f"Magic-byte mismatch: PE executable masquerading as '.{ext or 'unknown'}'.")
        signals.append(
            {
                "rule": "Executable Masquerading (Magic Mismatch)",
                "points": 50,
                "severity": "Critical",
                "detail": f"'{clean_name}' starts with MZ/PE executable header despite '.{ext}' extension.",
                "category": "Malware",
            }
        )

    zip_info = None
    if detected_mime == "application/zip" or ext == "zip":
        zip_info = inspect_zip_members(data)
        if zip_info.get("suspicious_inner"):
            inner_list = ", ".join(zip_info["suspicious_inner"][:5])
            risk_notes.append(f"Archive contains suspicious payloads: {inner_list}")
            signals.append(
                {
                    "rule": "Suspicious Payload Inside Archive",
                    "points": 45,
                    "severity": "High",
                    "detail": f"ZIP archive contains executable/script files: {inner_list}",
                    "category": "Malware",
                }
            )
        elif is_archive:
            risk_notes.append("Compressed archive file detected; inspect contents before handling.")
            signals.append(
                {
                    "rule": "Archive Attachment Detected",
                    "points": 18,
                    "severity": "Medium",
                    "detail": f"Archive '{clean_name}' may conceal malicious payloads.",
                    "category": "Suspicious",
                }
            )
    elif is_archive:
        risk_notes.append("Compressed or disk-image archive detected.")
        signals.append(
            {
                "rule": "Archive / Container File",
                "points": 20,
                "severity": "Medium",
                "detail": f"Archive '{clean_name}' requires safe inspection.",
                "category": "Suspicious",
            }
        )

    if entropy >= 7.3 and not is_archive and ext not in {"jpg", "jpeg", "png", "gif", "webp", "pdf"}:
        risk_notes.append(f"Elevated Shannon entropy ({entropy}) suggests packing or obfuscation.")
        signals.append(
            {
                "rule": "High File Entropy (Possible Packing)",
                "points": 15,
                "severity": "Medium",
                "detail": f"Byte entropy measured at {entropy}/8.0.",
                "category": "Malware",
            }
        )

    # Double extension check like invoice.pdf.exe or statement.docx.js
    parts = clean_name.split(".")
    if len(parts) >= 3 and parts[-1].lower() in SUSPICIOUS_EXTENSIONS:
        risk_notes.append("Double-extension filename trick detected.")
        signals.append(
            {
                "rule": "Double Extension Trick",
                "points": 25,
                "severity": "High",
                "detail": f"Filename '{clean_name}' uses multiple extensions to disguise payload.",
                "category": "Malware",
            }
        )

    is_suspicious = bool(signals)
    return {
        "filename": clean_name,
        "extension": ext,
        "mime_type": declared_mime or detected_mime,
        "detected_mime": detected_mime,
        "magic_label": magic_label,
        "size_bytes": len(data),
        "entropy": entropy,
        "hashes": hashes,
        "is_archive": is_archive,
        "is_suspicious": is_suspicious,
        "zip_inspection": zip_info,
        "risk_notes": risk_notes,
        "signals": signals,
    }
