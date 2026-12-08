MITRE_MAPPING = {
    "IR-001": [
        {
            "technique_id": "T1110",
            "technique_name": "Brute Force",
            "tactic": "Credential Access"
        },
        {
            "technique_id": "T1078",
            "technique_name": "Valid Accounts",
            "tactic": "Initial Access"
        }
    ]
}


def map_findings(findings):

    mappings = []

    for finding in findings:

        techniques = MITRE_MAPPING.get(
            finding["rule_id"], []
        )

        for technique in techniques:

            mappings.append({
                "rule_id": finding["rule_id"],
                "finding": finding["title"],
                "mapping_status": "POTENTIAL",
                **technique
            })

    return mappings