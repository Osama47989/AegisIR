from aegisir.timeline.builder import build_timeline
from aegisir.timeline.correlator import correlate_events
from aegisir.timeline.reconstruction import reconstruct_incident


def make_event(
    sequence,
    second,
    event_type,
    username="admin",
    ip="192.0.2.10"
):

    return {
        "event_id": str(sequence),
        "evidence_id": "test-evidence",
        "timestamp": (
            f"2026-12-08T08:00:{second:02d}Z"
        ),
        "event_type": event_type,
        "username": username,
        "source_ip": ip,
        "process_name": None,
        "raw_message": event_type
    }


def suspicious_sequence():

    return [
        make_event(1, 1, "LOGIN_FAILED"),
        make_event(2, 2, "LOGIN_FAILED"),
        make_event(3, 3, "LOGIN_FAILED"),
        make_event(4, 4, "LOGIN_SUCCESS")
    ]


def test_timeline_sorting():

    events = [
        make_event(2, 10, "LOGIN_SUCCESS"),
        make_event(1, 1, "LOGIN_FAILED")
    ]

    timeline = build_timeline(events)

    assert timeline[0]["event_id"] == "1"


def test_elapsed_time():

    timeline = build_timeline([
        make_event(1, 1, "LOGIN_FAILED"),
        make_event(2, 10, "LOGIN_SUCCESS")
    ])

    assert timeline[1][
        "seconds_since_previous"
    ] == 9


def test_suspicious_authentication():

    findings = correlate_events(
        build_timeline(suspicious_sequence())
    )

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "IR-001"


def test_normal_authentication():

    findings = correlate_events(
        build_timeline([
            make_event(1, 1, "LOGIN_SUCCESS")
        ])
    )

    assert findings == []


def test_different_source_ip():

    events = suspicious_sequence()

    events[-1]["source_ip"] = "192.0.2.20"

    findings = correlate_events(
        build_timeline(events)
    )

    assert findings == []


def test_expired_time_window():

    findings = correlate_events(
        build_timeline(suspicious_sequence()),
        window_seconds=1
    )

    assert findings == []


def test_privilege_escalation_correlation():

    events = suspicious_sequence()

    events.append(
        make_event(5, 20, "PRIVILEGE_ESCALATION")
    )

    findings = correlate_events(
        build_timeline(events)
    )

    assert any(
        finding["rule_id"] == "IR-002"
        for finding in findings
    )


def test_empty_timeline():

    assert build_timeline([]) == []
    assert correlate_events([]) == []


def test_incident_reconstruction():

    analysis = {
        "evidence_id": "test-evidence",
        "events": suspicious_sequence()
    }

    incident = reconstruct_incident(analysis)

    assert incident["total_events"] == 4
    assert incident["total_findings"] == 1
    assert incident["severity_summary"]["HIGH"] == 1