from aegisir.reporting.pdf_report import generate_pdf_report


def sample_report():

    return {
        "forensic_analysis": {
            "evidence_id": "test-evidence",
            "integrity_status": "VERIFIED",
            "total_events": 6,
            "rejected_events": 0
        },
        "incident_reconstruction": {
            "total_findings": 3,
            "incident_duration_seconds": 119,
            "timeline": [],
            "findings": []
        },
        "threat_intelligence": [],
        "incident_response": {
            "classification": {
                "status": "INVESTIGATION_REQUIRED",
                "categories": [
                    "Suspected Account Compromise"
                ],
                "confirmed_compromise": False
            },
            "risk_assessment": {
                "risk_score": 90,
                "severity": "CRITICAL",
                "escalation_required": True
            },
            "mitre_attack": [],
            "recommendations": []
        }
    }


def test_pdf_generation(tmp_path):

    output = tmp_path / "report.pdf"

    generate_pdf_report(
        sample_report(),
        output
    )

    assert output.is_file()


def test_pdf_signature(tmp_path):

    output = tmp_path / "report.pdf"

    generate_pdf_report(
        sample_report(),
        output
    )

    assert output.read_bytes().startswith(b"%PDF")


def test_pdf_not_empty(tmp_path):

    output = tmp_path / "report.pdf"

    generate_pdf_report(
        sample_report(),
        output
    )

    assert output.stat().st_size > 1000


def test_report_directory_creation(tmp_path):

    output = (
        tmp_path
        / "nested"
        / "reports"
        / "report.pdf"
    )

    generate_pdf_report(
        sample_report(),
        output
    )

    assert output.exists()


def test_empty_report(tmp_path):

    output = tmp_path / "empty.pdf"

    generate_pdf_report({}, output)

    assert output.exists()


def test_report_return_path(tmp_path):

    output = tmp_path / "report.pdf"

    result = generate_pdf_report(
        sample_report(),
        output
    )

    assert result == output


def test_special_character_handling(tmp_path):

    report = sample_report()

    report["forensic_analysis"]["evidence_id"] = (
        "Evidence <123> & test"
    )

    output = tmp_path / "special.pdf"

    generate_pdf_report(
        report,
        output
    )

    assert output.exists()