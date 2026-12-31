from datetime import datetime, timezone


def format_bytes(size_bytes: int | None) -> str:
    """Format byte counts into human-readable SOC sizes (e.g., 23.4 KB, 842 KB)."""
    if size_bytes is None or size_bytes < 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB"]
    val = float(size_bytes)
    for unit in units:
        if val < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(val)} B"
            return f"{val:.1f} {unit}" if val < 100 else f"{round(val)} {unit}"
        val /= 1024.0
    return f"{size_bytes} B"


def format_duration_ms(duration_ms: int | float | None) -> str:
    """Format millisecond duration into seconds string like '2.3s'."""
    if not duration_ms:
        return "0.0s"
    seconds = float(duration_ms) / 1000.0
    if seconds < 10:
        return f"{seconds:.1f}s"
    return f"{seconds:.0f}s"


def format_timestamp(dt: datetime | None) -> str:
    """Format UTC datetime cleanly for SOC tables and header cards."""
    if not dt:
        return "—"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.strftime("%b %d, %Y, %H:%M:%S")


def risk_level_from_score(score: int) -> str:
    """Classify 0-100 risk score per specification."""
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def risk_theme_class(risk_level: str) -> str:
    """Map risk level to UI CSS theme token."""
    mapping = {
        "Critical": "critical",
        "High": "high",
        "Medium": "medium",
        "Low": "low",
    }
    return mapping.get(risk_level or "Low", "low")
