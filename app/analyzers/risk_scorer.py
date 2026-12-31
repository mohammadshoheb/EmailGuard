from app.utils.formatting import risk_level_from_score


def evaluate_risk(
    signals: list[dict],
    default_category: str = "Clean",
    benign_summary: str = "No significant threat indicators identified.",
) -> dict:
    """
    Compute explainable 0-100 risk score, classification, threat category, and verdict summary.

    Each signal item: {"rule": str, "points": int, "severity": str, "detail": str, "category": str}
    """
    deduped: list[dict] = []
    seen_rules: set[str] = set()
    total_points = 0
    category_votes: dict[str, int] = {}

    for sig in signals:
        rule = sig.get("rule", "Signal")
        points = max(0, int(sig.get("points", 0)))
        if rule in seen_rules and points > 0:
            continue
        seen_rules.add(rule)
        total_points += points
        deduped.append(
            {
                "rule": rule,
                "points": points,
                "severity": sig.get("severity", "Low"),
                "detail": sig.get("detail", ""),
            }
        )
        cat = sig.get("category")
        if cat and points > 0:
            category_votes[cat] = category_votes.get(cat, 0) + points

    score = max(0, min(100, total_points))
    risk_level = risk_level_from_score(score)

    if category_votes:
        threat_category = max(category_votes.items(), key=lambda kv: kv[1])[0]
    elif score >= 60:
        threat_category = "Suspicious"
    else:
        threat_category = default_category if score < 30 else "Suspicious"

    if score >= 80:
        verdict = f"Critical threat indicators detected — likely {threat_category}"
    elif score >= 60:
        verdict = f"This artifact exhibits High Risk indicators ({threat_category})"
    elif score >= 30:
        verdict = f"Moderate anomalies observed — warrants analyst review ({threat_category})"
    else:
        verdict = benign_summary

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "threat_category": threat_category,
        "verdict_summary": verdict,
        "risk_reasons": sorted(deduped, key=lambda x: x["points"], reverse=True),
    }
