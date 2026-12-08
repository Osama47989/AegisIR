from collections import Counter

from aegisir.evidence.verifier import verify_evidence
from aegisir.evidence.models import EvidenceRecord
from aegisir.forensics.parser import parse_log
from aegisir.forensics.ioc_extractor import extract_iocs

from pathlib import Path


def analyze_evidence(metadata_path):

    metadata_path = Path(metadata_path)

    verification = verify_evidence(metadata_path)

    if verification["status"] != "VERIFIED":

        raise RuntimeError(
            "Analysis blocked: evidence integrity failure"
        )

    record = EvidenceRecord.model_validate_json(
        metadata_path.read_text(encoding="utf-8")
    )

    events, rejected = parse_log(
        record.stored_path,
        record.evidence_id
    )

    event_counts = Counter(
        event.event_type for event in events
    )

    user_counts = Counter(
        event.username
        for event in events
        if event.username
    )

    ip_counts = Counter(
        event.source_ip
        for event in events
        if event.source_ip
    )

    return {
        "evidence_id": record.evidence_id,
        "integrity_status": verification["status"],
        "total_events": len(events),
        "rejected_events": len(rejected),
        "event_statistics": dict(event_counts),
        "user_activity": dict(user_counts),
        "ip_activity": dict(ip_counts),
        "indicators": extract_iocs(events),
        "parsing_errors": rejected,
        "events": [
            event.model_dump(mode="json")
            for event in events
        ]
    }