from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


NAVY = colors.HexColor("#0F172A")
BLUE = colors.HexColor("#2563EB")
GREY = colors.HexColor("#F1F5F9")


def generate_pdf_report(report, output_path):

    output_path = Path(output_path)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    styles = getSampleStyleSheet()

    story = []

    analysis = report.get(
        "forensic_analysis", {}
    )

    incident = report.get(
        "incident_reconstruction", {}
    )

    intelligence = report.get(
        "threat_intelligence", []
    )

    response = report.get(
        "incident_response", {}
    )

    risk = response.get(
        "risk_assessment", {}
    )

    classification = response.get(
        "classification", {}
    )

    def text(value):

        return Paragraph(
            escape(str(value)),
            styles["BodyText"]
        )

    def heading(value):

        story.append(
            Paragraph(
                escape(value),
                styles["Heading2"]
            )
        )

        story.append(Spacer(1, 6))

    def paragraph(value):

        story.append(text(value))
        story.append(Spacer(1, 6))

    def table(headers, rows, widths):

        data = [
            [text(value) for value in headers]
        ]

        for row in rows:

            data.append([
                text(value) for value in row
            ])

        result = Table(
            data,
            colWidths=widths,
            repeatRows=1,
            hAlign="LEFT"
        )

        result.setStyle(TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.HexColor("#CBD5E1")
            ),
            (
                "ROWBACKGROUNDS",
                (0, 1),
                (-1, -1),
                [colors.white, GREY]
            ),
            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.4,
                colors.lightgrey
            ),
            (
                "VALIGN",
                (0, 0),
                (-1, -1),
                "TOP"
            ),
            (
                "TOPPADDING",
                (0, 0),
                (-1, -1),
                6
            ),
            (
                "BOTTOMPADDING",
                (0, 0),
                (-1, -1),
                6
            )
        ]))

        story.append(result)
        story.append(Spacer(1, 12))

    # Report Header

    story.append(
        Paragraph(
            "AEGISIR",
            styles["Title"]
        )
    )

    story.append(
        Paragraph(
            "Incident Response and Digital Forensics Report",
            styles["Heading2"]
        )
    )

    paragraph(
        "Generated: "
        + datetime.now(timezone.utc).isoformat()
    )

    paragraph(
        "Classification: Confidential - Investigation Material"
    )

    # Executive Summary

    heading("1. Executive Summary")

    paragraph(
        f"The investigation identified "
        f"{incident.get('total_findings', 0)} "
        f"correlated security findings across "
        f"{analysis.get('total_events', 0)} "
        f"security events."
    )

    paragraph(
        f"Investigation priority: "
        f"{risk.get('severity', 'UNKNOWN')}. "
        f"Risk score: "
        f"{risk.get('risk_score', 0)}/100."
    )

    # Evidence Information

    heading("2. Evidence Information")

    table(
        ["Field", "Value"],
        [
            [
                "Evidence ID",
                analysis.get("evidence_id", "Unknown")
            ],
            [
                "Recorded Integrity Status",
                analysis.get("integrity_status", "Unknown")
            ],
            [
                "Accepted Events",
                analysis.get("total_events", 0)
            ],
            [
                "Rejected Events",
                analysis.get("rejected_events", 0)
            ]
        ],
        [55 * mm, 115 * mm]
    )

    paragraph(
        "Integrity status represents verification "
        "at analysis time, not a fresh verification."
    )

    # Incident Classification

    heading("3. Incident Classification")

    paragraph(
        classification.get("status", "UNKNOWN")
    )

    for category in classification.get(
        "categories", []
    ):

        paragraph(f"- {category}")

    paragraph(
        "Confirmed compromise: "
        + str(
            classification.get(
                "confirmed_compromise", False
            )
        )
    )

    # Risk Assessment

    heading("4. Risk Assessment")

    table(
        ["Metric", "Value"],
        [
            [
                "Risk Score",
                risk.get("risk_score", 0)
            ],
            [
                "Severity",
                risk.get("severity", "UNKNOWN")
            ],
            [
                "Escalation Required",
                risk.get("escalation_required", False)
            ],
            [
                "Observed Time Span",
                incident.get(
                    "incident_duration_seconds", 0
                )
            ]
        ],
        [85 * mm, 85 * mm]
    )

    # Timeline

    heading("5. Incident Timeline")

    timeline_rows = []

    for event in incident.get("timeline", []):

        timeline_rows.append([
            event.get("sequence", ""),
            event.get("timestamp", ""),
            event.get("event_type", ""),
            event.get("username") or "-"
        ])

    if timeline_rows:

        table(
            ["No.", "Timestamp (UTC)", "Event", "User"],
            timeline_rows,
            [10 * mm, 57 * mm, 63 * mm, 40 * mm]
        )

    else:

        paragraph("No timeline events available.")

    # Security Findings

    heading("6. Correlated Security Findings")

    for finding in incident.get("findings", []):

        paragraph(
            f"{finding.get('rule_id')} - "
            f"{finding.get('title')}"
        )

        paragraph(
            f"Severity: {finding.get('severity')} | "
            f"Confidence: {finding.get('confidence')}"
        )

        paragraph(
            finding.get("description", "")
        )

    # Threat Intelligence

    heading("7. Threat Intelligence")

    intelligence_rows = []

    for item in intelligence:

        intelligence_rows.append([
            item.get("indicator", ""),
            item.get("reputation", ""),
            item.get("risk_score"),
            item.get("source", "")
        ])

    if intelligence_rows:

        table(
            [
                "Indicator",
                "Reputation",
                "Risk",
                "Source"
            ],
            intelligence_rows,
            [48 * mm, 35 * mm, 15 * mm, 72 * mm]
        )

    else:

        paragraph(
            "No threat intelligence available."
        )

    # MITRE ATT&CK

    heading("8. MITRE ATT&CK Mapping")

    mitre_rows = []

    for item in response.get("mitre_attack", []):

        mitre_rows.append([
            item.get("technique_id", ""),
            item.get("technique_name", ""),
            item.get("tactic", ""),
            item.get("mapping_status", "")
        ])

    if mitre_rows:

        table(
            ["Technique", "Name", "Tactic", "Status"],
            mitre_rows,
            [30 * mm, 55 * mm, 50 * mm, 35 * mm]
        )

    else:

        paragraph("No technique mappings available.")

    # Response Recommendations

    heading("9. Incident Response Recommendations")

    for number, item in enumerate(
        response.get("recommendations", []),
        start=1
    ):

        paragraph(
            f"{number}. "
            f"[{item.get('phase')}] "
            f"{item.get('action')}"
        )

    paragraph(
        "All response actions require human approval. "
        "No containment or remediation actions "
        "have been automatically executed."
    )

    # Conclusion

    heading("10. Investigation Conclusion")

    paragraph(
        "The findings represent potential security "
        "incidents requiring analyst investigation. "
        "They do not independently establish "
        "successful compromise."
    )

    paragraph(
        "Risk scores are heuristic. Simulated threat "
        "intelligence may influence classification. "
        "MITRE ATT&CK mappings represent hypotheses."
    )

    # Page Footer

    def footer(canvas, document):

        canvas.saveState()

        canvas.setStrokeColor(BLUE)

        canvas.line(
            20 * mm,
            17 * mm,
            190 * mm,
            17 * mm
        )

        canvas.setFont("Helvetica", 8)

        canvas.setFillColor(NAVY)

        canvas.drawString(
            20 * mm,
            11 * mm,
            "AegisIR | Confidential Investigation Report"
        )

        canvas.drawRightString(
            190 * mm,
            11 * mm,
            f"Page {document.page}"
        )

        canvas.restoreState()

    document = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=20 * mm,
        bottomMargin=25 * mm,
        title="AegisIR Forensic Investigation Report",
        author="AegisIR"
    )

    document.build(
        story,
        onFirstPage=footer,
        onLaterPages=footer
    )

    return output_path