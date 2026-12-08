INCIDENT_CATEGORIES = {
    "IR-001": "Suspected Account Compromise",
    "IR-002": "Suspected Privilege Escalation",
    "IR-003": "Suspicious Process Activity"
}


def classify_incident(findings):

    categories = set()

    for finding in findings:

        category = INCIDENT_CATEGORIES.get(
            finding["rule_id"]
        )

        if category:
            categories.add(category)

    if not findings:
        status = "NO_FINDINGS"

    else:
        status = "INVESTIGATION_REQUIRED"

    return {
        "status": status,
        "categories": sorted(categories),
        "total_categories": len(categories),
        "confirmed_compromise": False
    }