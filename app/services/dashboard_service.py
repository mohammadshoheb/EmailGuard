from datetime import datetime, timedelta, timezone

from sqlalchemy import func

from app.extensions import db
from app.models import Alert, IOC, Investigation
from app.utils.formatting import format_duration_ms, format_timestamp


def _pct_delta(current: int, previous: int) -> tuple[str, str]:
    """Return formatted percentage delta and direction ('up' | 'down' | 'flat') from real counts."""
    if previous == 0:
        if current == 0:
            return "0%", "flat"
        return "+100%", "up"
    delta = round(((current - previous) / previous) * 100)
    if delta > 0:
        return f"+{delta}%", "up"
    if delta < 0:
        return f"{delta}%", "down"
    return "0%", "flat"


def get_top_kpi_metrics() -> dict:
    """Compute the 4 global KPI card metrics strictly from database records."""
    now = datetime.now(timezone.utc)
    week_ago = now - timedelta(days=7)
    two_weeks_ago = now - timedelta(days=14)

    total_analyses = db.session.query(func.count(Investigation.id)).scalar() or 0
    malicious_detected = (
        db.session.query(func.count(Investigation.id))
        .filter(Investigation.risk_score >= 60)
        .scalar()
        or 0
    )
    safe_emails = (
        db.session.query(func.count(Investigation.id))
        .filter(Investigation.risk_score < 30)
        .scalar()
        or 0
    )
    avg_ms = db.session.query(func.avg(Investigation.analysis_duration_ms)).scalar() or 0

    # Real 7-day vs previous 7-day deltas
    cur_total = Investigation.query.filter(Investigation.created_at >= week_ago).count()
    prev_total = Investigation.query.filter(
        Investigation.created_at >= two_weeks_ago, Investigation.created_at < week_ago
    ).count()
    total_delta, total_dir = _pct_delta(cur_total, prev_total)

    cur_mal = Investigation.query.filter(
        Investigation.created_at >= week_ago, Investigation.risk_score >= 60
    ).count()
    prev_mal = Investigation.query.filter(
        Investigation.created_at >= two_weeks_ago,
        Investigation.created_at < week_ago,
        Investigation.risk_score >= 60,
    ).count()
    mal_delta, mal_dir = _pct_delta(cur_mal, prev_mal)

    cur_safe = Investigation.query.filter(
        Investigation.created_at >= week_ago, Investigation.risk_score < 30
    ).count()
    prev_safe = Investigation.query.filter(
        Investigation.created_at >= two_weeks_ago,
        Investigation.created_at < week_ago,
        Investigation.risk_score < 30,
    ).count()
    safe_delta, safe_dir = _pct_delta(cur_safe, prev_safe)

    cur_avg = (
        db.session.query(func.avg(Investigation.analysis_duration_ms))
        .filter(Investigation.created_at >= week_ago)
        .scalar()
        or 0
    )
    prev_avg = (
        db.session.query(func.avg(Investigation.analysis_duration_ms))
        .filter(Investigation.created_at >= two_weeks_ago, Investigation.created_at < week_ago)
        .scalar()
        or 0
    )
    avg_delta, avg_dir = _pct_delta(int(cur_avg), int(prev_avg))

    latest_inv = Investigation.query.order_by(Investigation.updated_at.desc()).first()
    last_updated = format_timestamp(latest_inv.updated_at if latest_inv else now)

    return {
        "total_analyses": total_analyses,
        "malicious_detected": malicious_detected,
        "safe_emails": safe_emails,
        "avg_analysis_time": format_duration_ms(avg_ms),
        "total_delta": total_delta,
        "total_dir": total_dir,
        "mal_delta": mal_delta,
        "mal_dir": mal_dir,
        "safe_delta": safe_delta,
        "safe_dir": safe_dir,
        "avg_delta": avg_delta,
        "avg_dir": avg_dir,
        "last_updated": last_updated,
    }


def get_dashboard_data() -> dict:
    """Gather all live SOC dashboard datasets from the database."""
    kpis = get_top_kpi_metrics()

    recent_investigations = (
        Investigation.query.order_by(Investigation.created_at.desc()).limit(8).all()
    )
    latest_malicious_iocs = (
        IOC.query.filter(IOC.reputation.in_(["Malicious", "Suspicious"]))
        .order_by(IOC.last_seen.desc())
        .limit(7)
        .all()
    )
    recent_alerts = Alert.query.order_by(Alert.created_at.desc()).limit(6).all()

    # Threat distribution by risk level
    risk_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    rows = (
        db.session.query(Investigation.risk_level, func.count(Investigation.id))
        .group_by(Investigation.risk_level)
        .all()
    )
    for level, cnt in rows:
        if level in risk_counts:
            risk_counts[level] = cnt

    # Investigation type breakdown
    type_counts = {"email": 0, "domain": 0, "ip": 0, "url": 0, "hash": 0, "file": 0}
    type_rows = (
        db.session.query(Investigation.investigation_type, func.count(Investigation.id))
        .group_by(Investigation.investigation_type)
        .all()
    )
    for inv_type, cnt in type_rows:
        if inv_type in type_counts:
            type_counts[inv_type] = cnt

    # 7-day activity timeline
    now = datetime.now(timezone.utc)
    activity_labels = []
    activity_total = []
    activity_malicious = []
    for offset in range(6, -1, -1):
        day = (now - timedelta(days=offset)).date()
        day_start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
        day_end = day_start + timedelta(days=1)
        total_day = Investigation.query.filter(
            Investigation.created_at >= day_start, Investigation.created_at < day_end
        ).count()
        mal_day = Investigation.query.filter(
            Investigation.created_at >= day_start,
            Investigation.created_at < day_end,
            Investigation.risk_score >= 60,
        ).count()
        activity_labels.append(day.strftime("%b %d"))
        activity_total.append(total_day)
        activity_malicious.append(mal_day)

    total_iocs = IOC.query.count()
    malicious_iocs_count = IOC.query.filter(IOC.reputation == "Malicious").count()
    open_cases_count = Investigation.query.filter(
        Investigation.status.in_(["Open", "In Progress"])
    ).count()

    return {
        "kpis": kpis,
        "recent_investigations": recent_investigations,
        "latest_malicious_iocs": latest_malicious_iocs,
        "recent_alerts": recent_alerts,
        "risk_counts": risk_counts,
        "type_counts": type_counts,
        "activity_chart": {
            "labels": activity_labels,
            "total": activity_total,
            "malicious": activity_malicious,
        },
        "summary_counts": {
            "total_iocs": total_iocs,
            "malicious_iocs": malicious_iocs_count,
            "open_cases": open_cases_count,
        },
    }
