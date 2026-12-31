from app.models import AttachmentRecord


def analyze_hash_local(file_hash: str, hash_type: str) -> dict:
    """Check local database quarantined attachments matching this hash before external intel."""
    col = {
        "MD5": AttachmentRecord.md5,
        "SHA1": AttachmentRecord.sha1,
        "SHA256": AttachmentRecord.sha256,
    }.get(hash_type, AttachmentRecord.sha256)

    matches = AttachmentRecord.query.filter(col == file_hash).limit(10).all()
    local_hits = [
        {
            "filename": m.filename,
            "mime_type": m.mime_type,
            "size_bytes": m.size_bytes,
            "is_suspicious": m.is_suspicious,
            "investigation_uid": m.investigation.uid if m.investigation else "",
        }
        for m in matches
    ]

    signals: list[dict] = []
    if any(h["is_suspicious"] for h in local_hits):
        signals.append(
            {
                "rule": "Matched Locally Quarantined Suspicious Attachment",
                "points": 40,
                "severity": "High",
                "detail": f"Hash matches {len(local_hits)} prior suspicious attachment record(s) in EmailGuard.",
                "category": "Malware",
            }
        )

    return {
        "hash": file_hash,
        "hash_type": hash_type,
        "local_matches": local_hits,
        "signals": signals,
    }
