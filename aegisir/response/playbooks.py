RESPONSE_PLAYBOOKS = {
    "IR-001": [
        {
            "phase": "Investigation",
            "action": "Review authentication history"
        },
        {
            "phase": "Investigation",
            "action": "Validate login activity with account owner"
        },
        {
            "phase": "Containment",
            "action": "Consider disabling affected account"
        },
        {
            "phase": "Remediation",
            "action": "Reset compromised credentials if confirmed"
        },
        {
            "phase": "Remediation",
            "action": "Review multifactor authentication controls"
        }
    ],
    "IR-002": [
        {
            "phase": "Investigation",
            "action": "Review privileged account activity"
        },
        {
            "phase": "Investigation",
            "action": "Examine permission and group membership changes"
        },
        {
            "phase": "Containment",
            "action": "Consider revoking unauthorised privileges"
        }
    ],
    "IR-003": [
        {
            "phase": "Investigation",
            "action": "Collect process metadata and file hashes"
        },
        {
            "phase": "Investigation",
            "action": "Review parent and child process activity"
        },
        {
            "phase": "Containment",
            "action": "Consider endpoint isolation if compromise is confirmed"
        },
        {
            "phase": "Remediation",
            "action": "Remove malicious artefacts after analyst approval"
        }
    ]
}


def generate_recommendations(findings):

    recommendations = []
    seen = set()

    for finding in findings:

        actions = RESPONSE_PLAYBOOKS.get(
            finding["rule_id"], []
        )

        for action in actions:

            if action["action"] in seen:
                continue

            seen.add(action["action"])

            recommendations.append({
                "rule_id": finding["rule_id"],
                "approval_required": True,
                "execution_status": "NOT_EXECUTED",
                **action
            })

    return recommendations