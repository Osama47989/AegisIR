import json

from pathlib import Path

from aegisir.evidence.collector import collect_evidence
from aegisir.forensics.analyzer import analyze_evidence
from aegisir.timeline.reconstruction import reconstruct_incident


def main():

    print("=" * 65)
    print("AegisIR - Incident Response & Digital Forensics")
    print("Version: 0.3.0")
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

    print("\n--- INVESTIGATION SUMMARY ---")

    print(
        f"Total findings: "
        f"{incident['total_findings']}"
    )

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
        "incident_reconstruction": incident
    }

    report_path.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    print(f"\n[+] Report saved: {report_path}")
    print("[+] Incident reconstruction completed")


if __name__ == "__main__":
    main()