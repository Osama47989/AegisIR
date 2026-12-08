import json

from pathlib import Path

from aegisir.evidence.collector import collect_evidence
from aegisir.forensics.analyzer import analyze_evidence
from aegisir.timeline.reconstruction import reconstruct_incident
from aegisir.intelligence.enrichment import IntelligenceEngine


def main():

    print("=" * 65)
    print("AegisIR - Incident Response & Digital Forensics")
    print("Version: 0.4.0")
    print("=" * 65)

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

    analysis = analyze_evidence(metadata_path)

    incident = reconstruct_incident(analysis)

    intelligence_engine = IntelligenceEngine(
        online_enabled=False
    )

    intelligence = intelligence_engine.enrich_indicators(
        analysis["indicators"]
    )

    print("\n--- FORENSIC ANALYSIS ---")
    print(f"Total events: {analysis['total_events']}")
    print(f"Rejected events: {analysis['rejected_events']}")

    print("\n--- INCIDENT TIMELINE ---")

    for event in incident["timeline"]:

        print(
            f"{event['sequence']} | "
            f"{event['timestamp']} | "
            f"{event['event_type']}"
        )

    print("\n--- CORRELATED FINDINGS ---")

    for finding in incident["findings"]:

        print(
            f"[{finding['severity']}] "
            f"{finding['rule_id']} - "
            f"{finding['title']}"
        )

    print("\n--- THREAT INTELLIGENCE ---")

    for result in intelligence:

        print(
            f"{result['indicator']} | "
            f"{result['reputation']} | "
            f"Risk: {result['risk_score']} | "
            f"Source: {result['source']}"
        )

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

    report_dir = Path("reports")
    report_dir.mkdir(exist_ok=True)

    report_path = (
        report_dir
        / f"{evidence.evidence_id}_incident.json"
    )

    report = {
        "forensic_analysis": analysis,
        "incident_reconstruction": incident,
        "threat_intelligence": intelligence
    }

    report_path.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    print(f"\n[+] Report saved: {report_path}")
    print("[+] Threat intelligence enrichment completed")
    print("[+] Incident investigation completed")


if __name__ == "__main__":
    main()