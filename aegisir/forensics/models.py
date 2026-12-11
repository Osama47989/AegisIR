from datetime import datetime

from pydantic import BaseModel, Field


class ForensicEvent(BaseModel):

    event_id: str
    evidence_id: str
    timestamp: datetime
    event_type: str

    username: str | None = None
    source_ip: str | None = None
    process_name: str | None = None

    raw_message: str

    attributes: dict[str, str] = Field(
        default_factory=dict
    )