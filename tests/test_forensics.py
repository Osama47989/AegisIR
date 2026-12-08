import pytest

from pathlib import Path

from aegisir.evidence.collector import collect_evidence
from aegisir.forensics.parser import parse_log
from aegisir.forensics.ioc_extractor import extract_iocs
from aegisir.forensics.analyzer import analyze_evidence


def test_valid_log(tmp_path):

    source = tmp_path / "test.log"

    source.write_text(
        "2026-12-08T08:00:01Z LOGIN_FAILED "
        "user=admin ip=192.0.2.10"
    )

    events, rejected = parse_log(source, "test-id")

    assert len(events) == 1
    assert len(rejected) == 0
    assert events[0].username == "admin"


def test_invalid_log(tmp_path):

    source = tmp_path / "invalid.log"
    source.write_text("Invalid security event")

    events, rejected = parse_log(source, "test-id")

    assert len(events) == 0
    assert len(rejected) == 1


def test_invalid_ip(tmp_path):

    source = tmp_path / "test.log"

    source.write_text(
        "2026-12-08T08:00:01Z LOGIN_FAILED "
        "ip=999.999.999.999"
    )

    events, rejected = parse_log(source, "test-id")

    assert len(events) == 0
    assert len(rejected) == 1


def test_ioc_extraction(tmp_path):

    source = tmp_path / "test.log"

    source.write_text(
        "2026-12-08T08:00:01Z LOGIN_SUCCESS "
        "user=admin ip=192.0.2.10"
    )

    events, _ = parse_log(source, "test-id")

    indicators = extract_iocs(events)

    assert indicators["ip_addresses"] == [
        "192.0.2.10"
    ]

    assert indicators["user_accounts"] == [
        "admin"
    ]


def test_forensic_analysis(tmp_path):

    source = tmp_path / "test.log"

    source.write_text(
        "2026-12-08T08:00:01Z LOGIN_SUCCESS "
        "user=admin"
    )

    evidence = collect_evidence(
        source,
        "Test Analyst",
        tmp_path / "storage"
    )

    metadata = (
        Path(evidence.stored_path).parent
        / "metadata.json"
    )

    result = analyze_evidence(metadata)

    assert result["total_events"] == 1
    assert result["integrity_status"] == "VERIFIED"


def test_compromised_evidence_blocked(tmp_path):

    source = tmp_path / "test.log"

    source.write_text(
        "2026-12-08T08:00:01Z LOGIN_SUCCESS"
    )

    evidence = collect_evidence(
        source,
        "Test Analyst",
        tmp_path / "storage"
    )

    stored = Path(evidence.stored_path)

    stored.write_text("Tampered evidence")

    metadata = stored.parent / "metadata.json"

    with pytest.raises(RuntimeError):
        analyze_evidence(metadata)