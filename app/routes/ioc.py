import csv
import io
import json

from flask import Blueprint, Response, abort, jsonify, render_template, request

from app.extensions import db
from app.models import IOC

ioc_bp = Blueprint("ioc", __name__)


def _filtered_iocs():
    q = (request.args.get("q") or "").strip()
    ioc_type = (request.args.get("type") or "").strip()
    reputation = (request.args.get("reputation") or "").strip()

    query = IOC.query
    if q:
        query = query.filter(IOC.value.ilike(f"%{q}%"))
    if ioc_type:
        query = query.filter(IOC.ioc_type == ioc_type)
    if reputation:
        query = query.filter(IOC.reputation == reputation)

    return query.order_by(IOC.last_seen.desc()).all(), {"q": q, "type": ioc_type, "reputation": reputation}


@ioc_bp.route("/iocs")
def explorer():
    """Centralized IOC Explorer with search, filtering, and export."""
    iocs, filters = _filtered_iocs()
    return render_template(
        "iocs/explorer.html",
        active_page="ioc_explorer",
        iocs=iocs,
        filters=filters,
    )


@ioc_bp.route("/iocs/<int:ioc_id>")
def ioc_detail(ioc_id: int):
    """Return IOC details and related investigations."""
    ioc = db.session.get(IOC, ioc_id)
    if not ioc:
        abort(404)
    related = [
        {
            "uid": link.investigation.uid,
            "target": link.investigation.target,
            "type": link.investigation.investigation_type,
            "risk_level": link.investigation.risk_level,
            "risk_score": link.investigation.risk_score,
            "context": link.context,
        }
        for link in ioc.investigation_links
    ]
    return jsonify(
        {
            "id": ioc.id,
            "ioc_type": ioc.ioc_type,
            "value": ioc.value,
            "reputation": ioc.reputation,
            "confidence": ioc.confidence,
            "detection_count": ioc.detection_count,
            "total_engines": ioc.total_engines,
            "source_summary": ioc.source_summary,
            "intel_data": ioc.intel_data,
            "first_seen": ioc.first_seen.isoformat() if ioc.first_seen else None,
            "last_seen": ioc.last_seen.isoformat() if ioc.last_seen else None,
            "related_investigations": related,
        }
    )


@ioc_bp.route("/iocs/export")
def export_iocs():
    """Export filtered IOCs as CSV or JSON."""
    fmt = (request.args.get("format") or "csv").lower()
    iocs, _ = _filtered_iocs()

    if fmt == "json":
        payload = [
            {
                "type": i.ioc_type,
                "value": i.value,
                "reputation": i.reputation,
                "confidence": i.confidence,
                "detections": f"{i.detection_count}/{i.total_engines}",
                "sources": i.source_summary,
                "first_seen": i.first_seen.isoformat() if i.first_seen else None,
                "last_seen": i.last_seen.isoformat() if i.last_seen else None,
            }
            for i in iocs
        ]
        return Response(
            json.dumps(payload, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=emailguard_iocs.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Type", "Value", "Reputation", "Confidence", "Detections", "Total Engines", "Source", "First Seen", "Last Seen"])
    for i in iocs:
        writer.writerow([
            i.ioc_type,
            i.value,
            i.reputation,
            i.confidence,
            i.detection_count,
            i.total_engines,
            i.source_summary,
            i.first_seen.isoformat() if i.first_seen else "",
            i.last_seen.isoformat() if i.last_seen else "",
        ])
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=emailguard_iocs.csv"},
    )
