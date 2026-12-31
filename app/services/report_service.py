from pathlib import Path
from xml.sax.saxutils import escape

from flask import current_app
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models import Investigation
from app.utils.formatting import format_bytes, format_timestamp
from app.utils.security import defang_indicator


def _p(text: str, style) -> Paragraph:
    return Paragraph(escape(str(text or "—")), style)


def generate_investigation_pdf(inv: Investigation) -> Path:
    """Generate a formatted SOC PDF investigation report and return its file path."""
    report_dir = Path(current_app.config["REPORT_FOLDER"])
    report_dir.mkdir(parents=True, exist_ok=True)
    out_path = report_dir / f"EmailGuard_Report_{inv.uid}.pdf"

    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"EmailGuard SOC Report - {inv.uid}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "EGTitle", parent=styles["Heading1"], fontSize=18, textColor=colors.HexColor("#0f172a"), spaceAfter=4
    )
    sub_style = ParagraphStyle(
        "EGSub", parent=styles["Normal"], fontSize=9.5, textColor=colors.HexColor("#475569"), spaceAfter=12
    )
    sec_style = ParagraphStyle(
        "EGSec",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#1d4ed8"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle("EGBody", parent=styles["Normal"], fontSize=9.2, leading=13)

    story = []
    story.append(_p("EmailGuard SOC Investigation Report", title_style))
    story.append(
        _p(
            f"Case ID: {inv.uid}  |  Type: {inv.investigation_type.upper()}  |  "
            f"Generated: {format_timestamp(inv.created_at)}  |  Status: {inv.status}",
            sub_style,
        )
    )

    # Executive Summary Table
    risk_hex = {
        "Critical": "#b91c1c",
        "High": "#dc2626",
        "Medium": "#d97706",
        "Low": "#059669",
    }.get(inv.risk_level, "#1d4ed8")

    summary_rows = [
        ["Investigation Target", _p(inv.target, body_style)],
        ["Risk Score & Classification", _p(f"{inv.risk_score}/100 ({inv.risk_level} Risk — {inv.threat_category})", body_style)],
        ["Analyst Assigned", _p(inv.analyst_name, body_style)],
        ["Verdict Summary", _p(inv.verdict_summary, body_style)],
    ]
    tbl = Table(summary_rows, colWidths=[1.9 * inch, 5.3 * inch])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eff6ff")),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#1e3a8a")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 6),
                ("TEXTCOLOR", (1, 1), (1, 1), colors.HexColor(risk_hex)),
            ]
        )
    )
    story.append(tbl)

    res = inv.analysis_results or {}

    # Header / Technical Findings
    hdr = res.get("header_analysis", {})
    if hdr:
        story.append(_p("1. Header & Technical Findings", sec_style))
        hdr_rows = [
            ["SPF", hdr.get("spf", "—"), "DKIM", hdr.get("dkim", "—")],
            ["DMARC", hdr.get("dmarc", "—"), "Originating IP", hdr.get("originating_ip", "—")],
            ["From Domain", hdr.get("from_domain", "—"), "Return-Path", hdr.get("return_path", "—")],
        ]
        ht = Table(hdr_rows, colWidths=[1.2 * inch, 2.4 * inch, 1.2 * inch, 2.4 * inch])
        ht.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f8fafc")),
                    ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#f8fafc")),
                    ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                    ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(ht)

    # URL Findings
    url_items = (res.get("url_analysis") or {}).get("items", [])
    story.append(_p("2. URL Analysis Findings", sec_style))
    if url_items:
        u_rows = [["Defanged URL", "Domain", "Flags"]]
        for u in url_items[:20]:
            u_rows.append(
                [
                    _p(defang_indicator(u.get("url", ""))[:80], body_style),
                    _p(defang_indicator(u.get("domain", "")), body_style),
                    _p(", ".join(u.get("flags", [])) or "None", body_style),
                ]
            )
        ut = Table(u_rows, colWidths=[3.2 * inch, 1.8 * inch, 2.2 * inch])
        ut.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(ut)
    else:
        story.append(_p("No URLs extracted in this investigation.", body_style))

    # Attachment Findings
    story.append(_p("3. Attachment & File Findings", sec_style))
    if inv.attachments:
        a_rows = [["Filename", "MIME Type", "Size", "SHA256", "Status"]]
        for a in inv.attachments:
            a_rows.append(
                [
                    _p(a.filename, body_style),
                    _p(a.mime_type, body_style),
                    format_bytes(a.size_bytes),
                    _p(a.sha256[:20] + "...", body_style),
                    "Suspicious" if a.is_suspicious else "Archive" if a.is_archive else "Normal",
                ]
            )
        at = Table(a_rows, colWidths=[1.8 * inch, 1.6 * inch, 0.8 * inch, 2.0 * inch, 1.0 * inch])
        at.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(at)
    else:
        story.append(_p("No file attachments associated with this investigation.", body_style))

    # Correlated IOCs
    story.append(_p("4. Extracted & Correlated IOCs", sec_style))
    if inv.ioc_links:
        i_rows = [["Type", "Indicator (Defanged)", "Reputation", "Context"]]
        for link in inv.ioc_links[:30]:
            val = defang_indicator(link.ioc.value) if link.ioc.ioc_type in ("url", "domain") else link.ioc.value
            i_rows.append(
                [
                    link.ioc.ioc_type.upper(),
                    _p(val[:70], body_style),
                    link.ioc.reputation,
                    _p(link.context, body_style),
                ]
            )
        it = Table(i_rows, colWidths=[0.8 * inch, 3.3 * inch, 1.1 * inch, 2.0 * inch])
        it.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(it)
    else:
        story.append(_p("No IOCs linked.", body_style))

    # Threat Intel Results
    story.append(_p("5. Threat Intelligence Provider Results", sec_style))
    providers = res.get("threat_intel_providers", [])
    if providers:
        p_rows = [["Provider", "Status", "Finding", "Timestamp"]]
        for pr in providers:
            p_rows.append(
                [
                    pr.get("provider", ""),
                    pr.get("status", ""),
                    _p(pr.get("summary", ""), body_style),
                    pr.get("timestamp", ""),
                ]
            )
        pt = Table(p_rows, colWidths=[1.3 * inch, 1.1 * inch, 3.2 * inch, 1.6 * inch])
        pt.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(pt)
    else:
        story.append(_p("External Threat Intelligence queries were not executed or not configured.", body_style))

    # Risk Explanation
    story.append(_p("6. Explainable Risk Score Rules", sec_style))
    if inv.risk_reasons:
        for r in inv.risk_reasons:
            story.append(_p(f"• [+{r.get('points', 0)}] {r.get('rule')}: {r.get('detail')}", body_style))
    else:
        story.append(_p("No risk penalty rules triggered.", body_style))

    # AI Insights
    ai = inv.ai_insights or {}
    story.append(_p("7. AI Insights (Narrative Interpretation — Separate from Verified Intel)", sec_style))
    story.append(_p(ai.get("summary", "No AI summary recorded."), body_style))
    for step in ai.get("recommended_steps", []):
        story.append(_p(f"• {step}", body_style))

    # Analyst Conclusion & Notes
    story.append(_p("8. Analyst Notes & Conclusion", sec_style))
    if inv.notes:
        for n in inv.notes:
            story.append(_p(f"[{format_timestamp(n.created_at)} - {n.author}] {n.content}", body_style))
    else:
        story.append(_p(f"Case Status: {inv.status}. No additional analyst notes logged.", body_style))

    story.append(Spacer(1, 0.2 * inch))
    story.append(_p("Generated by EmailGuard SOC Platform — Confidential Incident Artifact", sub_style))

    doc.build(story)
    return out_path
