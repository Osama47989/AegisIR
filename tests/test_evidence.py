from pathlib import Path

from aegisir.evidence.collector import collect_evidence
from aegisir.evidence.custody import verify_custody_chain
from aegisir.evidence.verifier import verify_evidence


def prepare_evidence(tmp_path):

    source = tmp_path / "sample.log"
    source.write_text("Simulated security event")

    storage = tmp_path / "evidence"

    record = collect_evidence(
        source,
        "Test Analyst",
        storage
    )

    metadata = (
        storage / record.evidence_id / "metadata.json"
    )

    return record, metadata, storage


def test_evidence_acquisition(tmp_path):

    record, metadata, _storage = prepare_evidence(tmp_path)

    assert record.integrity_verified is True
    assert metadata.exists()


def test_original_evidence_unchanged(tmp_path):

    record, _, _ = prepare_evidence(tmp_path)

    assert Path(record.original_path).read_bytes() == (
        Path(record.stored_path).read_bytes()
    )


def test_valid_evidence(tmp_path):

    _, metadata, _ = prepare_evidence(tmp_path)

    result = verify_evidence(metadata)

    assert result["status"] == "VERIFIED"


def test_evidence_tampering(tmp_path):

    record, metadata, _ = prepare_evidence(tmp_path)

    Path(record.stored_path).write_text(
        "Modified evidence"
    )

    result = verify_evidence(metadata)

    assert result["integrity_valid"] is False
    assert result["status"] == "INTEGRITY_VIOLATION"


def test_missing_evidence(tmp_path):

    record, metadata, _ = prepare_evidence(tmp_path)

    Path(record.stored_path).unlink()

    result = verify_evidence(metadata)

    assert result["file_exists"] is False
    assert result["status"] == "INTEGRITY_VIOLATION"


def test_valid_custody_chain(tmp_path):

    _, _, storage = prepare_evidence(tmp_path)

    assert verify_custody_chain(
        storage / "custody.jsonl"
    ) is True


def test_custody_tampering(tmp_path):

    _, _, storage = prepare_evidence(tmp_path)

    custody = storage / "custody.jsonl"

    content = custody.read_text(encoding="utf-8")

    custody.write_text(
        content.replace("Test Analyst", "Unknown User"),
        encoding="utf-8"
    )

    assert verify_custody_chain(custody) is False


def test_custody_record_deletion(tmp_path):

    _, _, storage = prepare_evidence(tmp_path)

    custody = storage / "custody.jsonl"

    records = custody.read_text(
        encoding="utf-8"
    ).splitlines()

    custody.write_text(
        "\n".join(records[1:]) + "\n",
        encoding="utf-8"
    )

    assert verify_custody_chain(custody) is False