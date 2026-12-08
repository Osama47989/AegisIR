import hashlib
import json

from datetime import datetime, timezone
from pathlib import Path


GENESIS_HASH = "0" * 64


def calculate_record_hash(record: dict) -> str:
    payload = json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":")
    )

    return hashlib.sha256(
        payload.encode("utf-8")
    ).hexdigest()


def verify_custody_chain(log_path: str | Path) -> bool:

    path = Path(log_path)

    if not path.is_file():
        return False

    previous_hash = GENESIS_HASH
    count = 0

    try:
        with path.open("r", encoding="utf-8") as file:

            for line in file:

                record = json.loads(line)
                stored_hash = record.pop("record_hash")

                if record["previous_hash"] != previous_hash:
                    return False

                if calculate_record_hash(record) != stored_hash:
                    return False

                previous_hash = stored_hash
                count += 1

    except (ValueError, KeyError, TypeError, OSError):
        return False

    return count > 0


def record_custody(
    evidence_id,
    action,
    performed_by,
    details,
    log_path
):

    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    previous_hash = GENESIS_HASH

    if path.exists():

        if not verify_custody_chain(path):
            raise RuntimeError("Invalid custody chain")

        records = path.read_text(
            encoding="utf-8"
        ).splitlines()

        previous_hash = json.loads(
            records[-1]
        )["record_hash"]

    record = {
        "evidence_id": evidence_id,
        "action": action,
        "performed_by": performed_by,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "details": details,
        "previous_hash": previous_hash
    }

    record["record_hash"] = calculate_record_hash(record)

    with path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record) + "\n")

    return record