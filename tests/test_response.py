from aegisir.response.mitre import map_findings
from aegisir.response.risk import assess_risk
from aegisir.response.classifier import classify_incident
from aegisir.response.playbooks import generate_recommendations
from aegisir.response.engine import investigate_response


def sample_findings():

    return [
        {
            "rule_id": "IR-001",
            "title": "Possible Account Compromise",
            "severity": "HIGH"
        }
    ]


def sample_intelligence():

    return [
        {
            "indicator": "192.0.2.105",
            "risk_score": 90,
            "reputation": "MALICIOUS"
        }
    ]


def test_mitre_mapping():

    mappings = map_findings(sample_findings())

    assert len(mappings) == 2

    assert any(
        item["technique_id"] == "T1110"
        for item in mappings
    )


def test_unknown_mitre_mapping():

    mappings = map_findings([
        {
            "rule_id": "UNKNOWN",
            "title": "Unknown Finding"
        }
    ])

    assert mappings == []


def test_critical_risk():

    result = assess_risk(
        sample_findings(),
        sample_intelligence()
    )

    assert result["risk_score"] == 90
    assert result["severity"] == "CRITICAL"


def test_high_risk():

    result = assess_risk(
        sample_findings(),
        []
    )

    assert result["severity"] == "HIGH"


def test_medium_risk():

    result = assess_risk(
        [{"severity": "MEDIUM"}],
        []
    )

    assert result["severity"] == "MEDIUM"


def test_no_findings_risk():

    result = assess_risk([], [])

    assert result["risk_score"] == 0
    assert result["severity"] == "INFORMATIONAL"


def test_incident_classification():

    result = classify_incident(
        sample_findings()
    )

    assert (
        "Suspected Account Compromise"
        in result["categories"]
    )

    assert result["confirmed_compromise"] is False


def test_empty_classification():

    result = classify_incident([])

    assert result["status"] == "NO_FINDINGS"


def test_response_recommendations():

    result = generate_recommendations(
        sample_findings()
    )

    assert len(result) > 0


def test_response_requires_approval():

    result = generate_recommendations(
        sample_findings()
    )

    assert all(
        item["approval_required"]
        for item in result
    )


def test_no_automatic_execution():

    result = generate_recommendations(
        sample_findings()
    )

    assert all(
        item["execution_status"] == "NOT_EXECUTED"
        for item in result
    )


def test_response_engine():

    result = investigate_response(
        {"findings": sample_findings()},
        sample_intelligence()
    )

    assert (
        result["risk_assessment"]["severity"]
        == "CRITICAL"
    )

    assert (
        result["response_mode"]
        == "RECOMMENDATION_ONLY"
    )


def test_escalation_required():

    result = assess_risk(
        sample_findings(),
        sample_intelligence()
    )

    assert result["escalation_required"] is True