from datetime import datetime, timezone


def build_timeline(events):

    sorted_events = sorted(
        events,
        key=lambda event: datetime.fromisoformat(
            event["timestamp"].replace("Z", "+00:00")
        )
    )

    timeline = []
    previous_time = None

    for sequence, event in enumerate(
        sorted_events, start=1
    ):

        current_time = datetime.fromisoformat(
            event["timestamp"].replace("Z", "+00:00")
        ).astimezone(timezone.utc)

        elapsed = (
            (current_time - previous_time).total_seconds()
            if previous_time else 0
        )

        timeline.append({
            "sequence": sequence,
            "timestamp": current_time.isoformat(),
            "event_id": event["event_id"],
            "evidence_id": event["evidence_id"],
            "event_type": event["event_type"],
            "username": event.get("username"),
            "source_ip": event.get("source_ip"),
            "process_name": event.get("process_name"),
            "seconds_since_previous": elapsed,
            "raw_message": event["raw_message"]
        })

        previous_time = current_time

    return timeline