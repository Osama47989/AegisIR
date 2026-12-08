import shutil
import uuid

from datetime import datetime, timezone
from pathlib import Path

from aegisir.evidence.models import EvidenceRecord
from aegisir.evidence.custody import record_custody
from aegisir.forensics.hashing import (
    calculate_sha256,
    verify_integrity
)


def collect_evidence(
    source_path: str | Path,
    collected_by: str,
    storage_dir: str | Path = "evidence_store"
) -> EvidenceRecord:

    source = Path(source_path).resolve()
    storage = Path(storage_dir).resolve()

    if not source.is_file():
        raise FileNotFoundError(source)

    evidence_id = str(uuid.uuid4())

    destination_dir = storage / evidence_id
    destination_dir.mkdir(parents=True, exist_ok=False)

    destination = destination_dir / source.name

    original_hash = calculate_sha256(source)

    shutil.copy2(source, destination)

    verified = (
        verify_integrity(destination, original_hash)
        and verify_integrity(source, original_hash)
    )

    record = EvidenceRecord(
        evidence_id=evidence_id,
        original_filename=source.name,
        original_path=str(source),
        stored_path=str(destination),
        file_size=destination.stat().st_size,
        sha256=original_hash,
        collected_at=datetime.now(timezone.utc),
        collected_by=collected_by,
        integrity_verified=verified
    )

    metadata_path = destination_dir / "metadata.json"

    metadata_path.write_text(
        record.model_dump_json(indent=4),
        encoding="utf-8"
    )

    record_custody(
        evidence_id=evidence_id,
        action="EVIDENCE_ACQUIRED",
        performed_by=collected_by,
        details=f"Evidence copied from {source}",
        log_path=storage / "custody.jsonl"
    )

    record_custody(
        evidence_id=evidence_id,
        action="INTEGRITY_VERIFICATION",
        performed_by=collected_by,
        details=f"SHA-256 verification: {verified}",
        log_path=storage / "custody.jsonl"
    )

    if not verified:
        raise RuntimeError(
            "Evidence integrity verification failed."
        )

    return record