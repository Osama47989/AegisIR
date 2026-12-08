SEVERITY_WEIGHTS = {
    "CRITICAL": 95,
    "HIGH": 70,
    "MEDIUM": 40,
    "LOW": 15
}


def assess_risk(findings, intelligence):

    finding_scores = [
        SEVERITY_WEIGHTS.get(
            finding["severity"], 0
        )
        for finding in findings
    ]

    intelligence_scores = [
        item["risk_score"]
        for item in intelligence
        if item.get("risk_score") is not None
    ]

    detection_score = max(
        finding_scores, default=0
    )

    intelligence_score = max(
        intelligence_scores, default=0
    )

    risk_score = max(
        detection_score,
        intelligence_score
    )

    if risk_score >= 90:
        severity = "CRITICAL"

    elif risk_score >= 70:
        severity = "HIGH"

    elif risk_score >= 40:
        severity = "MEDIUM"

    elif risk_score > 0:
        severity = "LOW"

    else:
        severity = "INFORMATIONAL"

    return {
        "risk_score": risk_score,
        "severity": severity,
        "detection_score": detection_score,
        "intelligence_score": intelligence_score,
        "escalation_required": (
            severity in ("CRITICAL", "HIGH")
        )
    }