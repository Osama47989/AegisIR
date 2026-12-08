from aegisir.timeline.builder import build_timeline
from aegisir.timeline.correlator import correlate_events


def reconstruct_incident(analysis):

    timeline = build_timeline(
        analysis["events"]
    )

    findings = correlate_events(timeline)

    severity_counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    for finding in findings:

        severity_counts[
            finding["severity"]
        ] += 1

    duration = sum(
        event["seconds_since_previous"]
        for event in timeline
    )

    return {
        "evidence_id": analysis["evidence_id"],
        "total_events": len(timeline),
        "total_findings": len(findings),
        "incident_duration_seconds": duration,
        "first_event": (
            timeline[0]["timestamp"]
            if timeline else None
        ),
        "last_event": (
            timeline[-1]["timestamp"]
            if timeline else None
        ),
        "severity_summary": severity_counts,
        "timeline": timeline,
        "findings": findings
    }