from pathlib import Path

from aegisir.evidence.models import EvidenceRecord
from aegisir.evidence.custody import verify_custody_chain
from aegisir.forensics.hashing import verify_integrity


def verify_evidence(metadata_path: str | Path) -> dict:

    metadata_path = Path(metadata_path)

    record = EvidenceRecord.model_validate_json(
        metadata_path.read_text(encoding="utf-8")
    )

    evidence_path = Path(record.stored_path)

    exists = evidence_path.is_file()

    integrity = (
        verify_integrity(evidence_path, record.sha256)
        if exists else False
    )

    custody_valid = verify_custody_chain(
        metadata_path.parent.parent / "custody.jsonl"
    )

    return {
        "evidence_id": record.evidence_id,
        "file_exists": exists,
        "integrity_valid": integrity,
        "custody_valid": custody_valid,
        "status": (
            "VERIFIED"
            if exists and integrity and custody_valid
            else "INTEGRITY_VIOLATION"
        )
    }