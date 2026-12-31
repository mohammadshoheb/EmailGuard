import json

import requests

from app.intelligence.base import get_provider_credentials


def _deterministic_ai_insights(
    investigation_type: str,
    target: str,
    risk_score: int,
    risk_level: str,
    threat_category: str,
    risk_reasons: list[dict],
    analysis_results: dict,
) -> dict:
    """
    Generate evidence-grounded SOC explanation directly from observed findings.
    Never asserts maliciousness without concrete supporting indicators.
    """
    sections: list[dict] = []
    steps: list[str] = []

    reasons_text = ", ".join(r.get("rule", "") for r in risk_reasons[:4]) or "no elevated risk rules"

    if investigation_type == "email":
        hdr = analysis_results.get("header_analysis", {})
        url_info = analysis_results.get("url_analysis", {})
        att_info = analysis_results.get("attachment_analysis", {})

        auth_summary = (
            f"SPF={hdr.get('spf', 'Missing')}, DKIM={hdr.get('dkim', 'Missing')}, "
            f"DMARC={hdr.get('dmarc', 'Missing')}."
        )
        if hdr.get("domain_mismatch") or hdr.get("spoofing_detected"):
            auth_summary += (
                f" Sender alignment discrepancy detected between From domain '{hdr.get('from_domain')}' "
                f"and Return-Path '{hdr.get('return_path')}'."
            )
        sections.append({"title": "Header & Authentication Assessment", "body": auth_summary})

        url_cnt = url_info.get("total_count", 0)
        susp_cnt = url_info.get("suspicious_count", 0)
        sections.append(
            {
                "title": "URL & Domain Assessment",
                "body": (
                    f"Extracted {url_cnt} URL(s); {susp_cnt} exhibited phishing or structural anomalies "
                    f"without executing or fetching external payloads directly."
                ),
            }
        )

        att_cnt = att_info.get("count", 0)
        susp_att = att_info.get("suspicious_count", 0)
        sections.append(
            {
                "title": "Attachment Risk Assessment",
                "body": (
                    f"Inspected {att_cnt} attachment(s) statically; {susp_att} flagged for risky extension, "
                    "archive container, or magic-byte mismatch."
                ),
            }
        )

        if risk_score >= 60:
            summary = (
                f"This email scored {risk_score}/100 ({risk_level} Risk — {threat_category}) based on "
                f"verified evidence: {reasons_text}."
            )
            steps = [
                "Quarantine the message across recipient mailboxes and block the sender domain/Return-Path if unauthorized.",
                "Verify whether any targeted recipients clicked extracted URLs in proxy/EDR telemetry.",
                "Submit extracted indicators to configured threat intelligence feeds and reset impacted credentials if interaction occurred.",
            ]
        elif risk_score >= 30:
            summary = (
                f"This email scored {risk_score}/100 ({risk_level} Risk). Moderate anomalies ({reasons_text}) "
                "warrant analyst review before releasing."
            )
            steps = [
                "Confirm sender legitimacy via out-of-band verification with the claimed organization.",
                "Inspect attachment hashes and URL destinations via sandbox providers before user delivery.",
            ]
        else:
            summary = (
                f"This email scored {risk_score}/100 ({risk_level} Risk). Static header, URL, and attachment "
                "checks revealed no strong malicious evidence."
            )
            steps = [
                "Optionally enrich extracted IOCs with external Threat Intelligence APIs if additional confidence is needed.",
                "Close investigation if consistent with legitimate business communications.",
            ]
    else:
        sections.append(
            {
                "title": "Risk Score Justification",
                "body": f"{investigation_type.upper()} '{target}' scored {risk_score}/100 ({risk_level}) due to: {reasons_text}.",
            }
        )
        intel_summary = analysis_results.get("threat_intel_summary", {})
        sections.append(
            {
                "title": "Threat Intelligence Context",
                "body": f"Aggregated provider status: {intel_summary.get('reputation', 'Unavailable')}. "
                "Unavailable/unconfigured APIs are never treated as clean detections.",
            }
        )
        summary = (
            f"{investigation_type.upper()} investigation for '{target}' yielded {risk_score}/100 ({risk_level} Risk) "
            f"driven by {reasons_text}."
        )
        if risk_score >= 60:
            steps = [
                "Block or watchlist the indicator in perimeter firewall, DNS RPZ, or Secure Email Gateway.",
                "Pivot in SIEM/EDR logs for historical communication or file execution matching this indicator.",
            ]
        else:
            steps = [
                "Correlate with additional Threat Intelligence providers if investigating a broader incident.",
                "Document analyst findings and update investigation status accordingly.",
            ]

    return {
        "mode": "Evidence-Grounded Local SOC Analyzer",
        "summary": summary,
        "sections": sections,
        "recommended_steps": steps,
    }


def generate_ai_insights(
    investigation_type: str,
    target: str,
    risk_score: int,
    risk_level: str,
    threat_category: str,
    risk_reasons: list[dict],
    analysis_results: dict,
) -> dict:
    """
    Produce AI insights grounded in observed evidence.
    Uses optional configured OpenAI-compatible endpoint if enabled; otherwise uses local synthesizer.
    """
    baseline = _deterministic_ai_insights(
        investigation_type,
        target,
        risk_score,
        risk_level,
        threat_category,
        risk_reasons,
        analysis_results,
    )

    ready, api_key, _, extra = get_provider_credentials("ai_provider")
    base_url = (extra.get("base_url") or "https://api.openai.com/v1").rstrip("/")
    model = extra.get("model") or "gpt-4o-mini"
    if not ready:
        return baseline

    try:
        evidence_payload = {
            "type": investigation_type,
            "target": target,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "threat_category": threat_category,
            "risk_reasons": risk_reasons[:8],
            "threat_intel_summary": analysis_results.get("threat_intel_summary", {}),
            "header_analysis": analysis_results.get("header_analysis", {}),
        }
        resp = requests.post(
            f"{base_url}/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={
                "model": model,
                "temperature": 0.2,
                "response_format": {"type": "json_object"},
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "You are a senior SOC cybersecurity analyst. Explain ONLY the provided verified evidence. "
                            "Never fabricate detections or claim an IOC is malicious without supporting evidence in the input. "
                            "Respond in JSON with keys: summary (string), recommended_steps (array of 3 concise strings)."
                        ),
                    },
                    {"role": "user", "content": json.dumps(evidence_payload)},
                ],
            },
            timeout=10,
        )
        if resp.status_code == 200:
            content = resp.json()["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            if isinstance(parsed.get("summary"), str) and parsed["summary"].strip():
                baseline["summary"] = parsed["summary"].strip()
                baseline["mode"] = f"External AI ({model}) — Grounded in Evidence"
            if isinstance(parsed.get("recommended_steps"), list) and parsed["recommended_steps"]:
                baseline["recommended_steps"] = [str(s) for s in parsed["recommended_steps"][:5]]
    except Exception:
        # Never fail an investigation if optional LLM endpoint is unreachable
        pass

    return baseline
