from aegisir.response.mitre import map_findings
from aegisir.response.risk import assess_risk
from aegisir.response.classifier import classify_incident
from aegisir.response.playbooks import generate_recommendations


def investigate_response(incident, intelligence):

    findings = incident["findings"]

    classification = classify_incident(findings)

    risk = assess_risk(
        findings,
        intelligence
    )

    mappings = map_findings(findings)

    recommendations = generate_recommendations(
        findings
    )

    return {
        "classification": classification,
        "risk_assessment": risk,
        "mitre_attack": mappings,
        "recommendations": recommendations,
        "response_mode": "RECOMMENDATION_ONLY"
    }