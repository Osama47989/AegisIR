import re
import uuid

from datetime import datetime
from pathlib import Path
from ipaddress import ip_address

from aegisir.forensics.models import ForensicEvent


LOG_PATTERN = re.compile(
    r"^(\S+)\s+([A-Z_]+)(?:\s+(.*))?$"
)

ATTRIBUTE_PATTERN = re.compile(
    r"(\w+)=([^\s]+)"
)


def parse_log(file_path, evidence_id):

    events = []
    rejected = []

    path = Path(file_path)

    for line_number, line in enumerate(
        path.read_text(
            encoding="utf-8"
        ).splitlines(),
        start=1
    ):

        line = line.strip()

        if not line:
            continue

        try:

            match = LOG_PATTERN.match(line)

            if not match:
                raise ValueError("Invalid log format")

            timestamp, event_type, payload = (
                match.groups()
            )

            event_time = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )

            if event_time.tzinfo is None:
                raise ValueError("Missing timezone")

            attributes = dict(
                ATTRIBUTE_PATTERN.findall(
                    payload or ""
                )
            )

            source_ip = attributes.get("ip")

            if source_ip:
                source_ip = str(
                    ip_address(source_ip)
                )

            event = ForensicEvent(
                event_id=str(uuid.uuid4()),
                evidence_id=evidence_id,
                timestamp=event_time,
                event_type=event_type,
                username=attributes.get("user"),
                source_ip=source_ip,
                process_name=attributes.get("process"),
                raw_message=line,
                attributes=attributes
            )

            events.append(event)

        except ValueError as error:

            rejected.append({
                "line_number": line_number,
                "reason": str(error),
                "raw_message": line
            })

    return events, rejected