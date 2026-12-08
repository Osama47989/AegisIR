from collections import defaultdict
from datetime import datetime


def event_time(event):

    return datetime.fromisoformat(
        event["timestamp"].replace("Z", "+00:00")
    )


def correlate_events(
    timeline,
    failure_threshold=3,
    window_seconds=300
):

    findings = []
    failed_logins = defaultdict(list)
    suspicious_logins = defaultdict(list)

    for event in timeline:

        event_type = event["event_type"]

        username = event.get("username")
        source_ip = event.get("source_ip")

        current_time = event_time(event)

        key = (username, source_ip)

        if event_type == "LOGIN_FAILED":

            if not username or not source_ip:
                continue

            failed_logins[key].append(event)

        elif event_type == "LOGIN_SUCCESS":

            if not username or not source_ip:
                continue

            recent_failures = [
                failure
                for failure in failed_logins[key]
                if 0 <= (
                    current_time - event_time(failure)
                ).total_seconds() <= window_seconds
            ]

            if len(recent_failures) >= failure_threshold:

                related_events = [
                    item["event_id"]
                    for item in recent_failures
                ] + [event["event_id"]]

                finding = {
                    "rule_id": "IR-001",
                    "title": "Possible Account Compromise",
                    "severity": "HIGH",
                    "confidence": "MEDIUM",
                    "username": username,
                    "source_ip": source_ip,
                    "failed_attempts": len(recent_failures),
                    "timestamp": event["timestamp"],
                    "related_events": related_events,
                    "description": (
                        "Repeated failed authentication "
                        "attempts followed by a successful "
                        "login from the same source."
                    )
                }

                findings.append(finding)

                suspicious_logins[username].append(event)

            failed_logins[key].clear()

        elif event_type == "PRIVILEGE_ESCALATION":

            if not username:
                continue

            for login in suspicious_logins[username]:

                elapsed = (
                    current_time - event_time(login)
                ).total_seconds()

                if 0 <= elapsed <= window_seconds:

                    findings.append({
                        "rule_id": "IR-002",
                        "title": (
                            "Privilege Escalation After "
                            "Suspicious Authentication"
                        ),
                        "severity": "HIGH",
                        "confidence": "MEDIUM",
                        "username": username,
                        "timestamp": event["timestamp"],
                        "related_events": [
                            login["event_id"],
                            event["event_id"]
                        ],
                        "description": (
                            "Privilege escalation occurred "
                            "shortly after a suspicious login."
                        )
                    })

        elif event_type == "SUSPICIOUS_PROCESS":

            findings.append({
                "rule_id": "IR-003",
                "title": "Suspicious Process Activity",
                "severity": "MEDIUM",
                "confidence": "LOW",
                "process_name": event.get("process_name"),
                "timestamp": event["timestamp"],
                "related_events": [
                    event["event_id"]
                ],
                "description": (
                    "A process was flagged as suspicious "
                    "in the source evidence. Further "
                    "investigation is required."
                )
            })

    return findings