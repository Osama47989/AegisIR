from datetime import datetime

from pydantic import BaseModel


class EvidenceRecord(BaseModel):
    evidence_id: str
    original_filename: str
    original_path: str
    stored_path: str
    file_size: int
    sha256: str
    collected_at: datetime
    collected_by: str
    integrity_verified: bool


class CustodyRecord(BaseModel):
    evidence_id: str
    action: str
    performed_by: str
    timestamp: datetime
    details: str