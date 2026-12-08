import json

from pathlib import Path

from aegisir.evidence.collector import collect_evidence
from aegisir.forensics.analyzer import analyze_evidence
from aegisir.timeline.reconstruction import reconstruct_incident
from aegisir.intelligence.enrichment import IntelligenceEngine
from aegisir.response.engine import investigate_response
from aegisir.reporting.pdf_report import generate_pdf_report


def main():

    print("=" * 70)
    print("AegisIR - Incident Response & Digital Forensics")
    print("Version: 0.7.0")
    print("=" * 70)

    # Evidence Acquisition

    evidence = collect_evidence(
        source_path="samples/authentication.log",
        collected_by="SOC Analyst"
    )

    print("\n[+] Evidence acquired")
    print(f"Evidence ID: {evidence.evidence_id}")
    print(f"SHA-256: {evidence.sha256}")
    print(f"Integrity: {evidence.integrity_verified}")

    metadata_path = (
        Path(evidence.stored_path).parent
        / "metadata.json"
    )

    # Forensic Analysis

    analysis = analyze_evidence(metadata_path)

    print("\n--- FORENSIC ANALYSIS ---")

    print(f"Total events: {analysis['total_events']}")
    print(f"Rejected events: {analysis['rejected_events']}")

    # Incident Reconstruction

    incident = reconstruct_incident(analysis)

    print("\n--- INCIDENT TIMELINE ---")

    for event in incident["timeline"]:

        print(
            f"{event['sequence']} | "
            f"{event['timestamp']} | "
            f"{event['event_type']}"
        )

    # Correlated Findings

    print("\n--- CORRELATED FINDINGS ---")

    for finding in incident["findings"]:

        print(
            f"[{finding['severity']}] "
            f"{finding['rule_id']} - "
            f"{finding['title']}"
        )

    # Threat Intelligence

    intelligence_engine = IntelligenceEngine(
        online_enabled=False
    )

    intelligence = intelligence_engine.enrich_indicators(
        analysis["indicators"]
    )

    print("\n--- THREAT INTELLIGENCE ---")

    for result in intelligence:

        print(
            f"{result['indicator']} | "
            f"{result['reputation']} | "
            f"Risk: {result['risk_score']} | "
            f"Source: {result['source']}"
        )

    # Incident Response

    response = investigate_response(
        incident,
        intelligence
    )

    classification = response["classification"]
    risk = response["risk_assessment"]

    print("\n--- INCIDENT CLASSIFICATION ---")

    print(f"Status: {classification['status']}")

    for category in classification["categories"]:

        print(f"  - {category}")

    # Risk Assessment

    print("\n--- RISK ASSESSMENT ---")

    print(f"Risk Score: {risk['risk_score']}/100")
    print(f"Severity: {risk['severity']}")

    print(
        f"Escalation Required: "
        f"{risk['escalation_required']}"
    )

    # MITRE ATT&CK

    print("\n--- MITRE ATT&CK MAPPING ---")

    for mapping in response["mitre_attack"]:

        print(
            f"{mapping['technique_id']} | "
            f"{mapping['technique_name']} | "
            f"{mapping['tactic']} | "
            f"{mapping['mapping_status']}"
        )

    # Response Recommendations

    print("\n--- RESPONSE RECOMMENDATIONS ---")

    for number, recommendation in enumerate(
        response["recommendations"],
        start=1
    ):

        print(
            f"{number}. "
            f"[{recommendation['phase']}] "
            f"{recommendation['action']}"
        )

    # Investigation Summary

    print("\n--- INVESTIGATION SUMMARY ---")

    print(f"Total findings: {incident['total_findings']}")

    print(
        f"Observed time span: "
        f"{incident['incident_duration_seconds']} seconds"
    )

    for severity, count in incident[
        "severity_summary"
    ].items():

        print(f"{severity}: {count}")

    print(
        f"Response Mode: "
        f"{response['response_mode']}"
    )

    # Report Generation

    report_dir = Path("reports")

    report_dir.mkdir(exist_ok=True)

    report = {
        "forensic_analysis": analysis,
        "incident_reconstruction": incident,
        "threat_intelligence": intelligence,
        "incident_response": response
    }

    json_path = (
        report_dir
        / f"{evidence.evidence_id}_incident.json"
    )

    json_path.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    pdf_path = (
        report_dir
        / f"{evidence.evidence_id}_incident.pdf"
    )

    generate_pdf_report(
        report,
        pdf_path
    )

    print("\n--- REPORT GENERATION ---")

    print(f"[+] JSON report: {json_path}")
    print(f"[+] PDF report: {pdf_path}")

    print("[+] Incident investigation completed")
    print("[+] Response recommendations generated")
    print("[+] Professional forensic report generated")


if __name__ == "__main__":
    main()