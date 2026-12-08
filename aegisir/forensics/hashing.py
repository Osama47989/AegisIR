import hashlib
import hmac
from pathlib import Path


def calculate_sha256(file_path: str | Path) -> str:
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def verify_integrity(
    file_path: str | Path,
    expected_hash: str
) -> bool:
    actual_hash = calculate_sha256(file_path)

    return hmac.compare_digest(
        actual_hash,
        expected_hash
    )