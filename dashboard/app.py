import json

from pathlib import Path

import streamlit as st


ROOT = Path(__file__).resolve().parents[1]
REPORT_DIR = ROOT / "reports"


st.set_page_config(
    page_title="AegisIR | Investigation Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


SEVERITY_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#22c55e",
    "INFORMATIONAL": "#38bdf8"
}


def load_reports():

    if not REPORT_DIR.exists():
        return []

    return sorted(
        REPORT_DIR.glob("*_incident.json"),
        key=lambda path: path.stat().st_mtime,
        reverse=True
    )


def load_report(path):

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


st.markdown("""
<style>

.stApp {
    background-color: #0b1120;
    color: #e2e8f0;
}

[data-testid="stSidebar"] {
    background-color: #111827;
}

[data-testid="stMetric"] {
    background-color: #172033;
    border: 1px solid #334155;
    padding: 18px;
    border-radius: 10px;
}

h1, h2, h3 {
    color: #e2e8f0;
}

</style>
""", unsafe_allow_html=True)


st.title("🛡️ AegisIR")

st.caption(
    "Incident Response & Digital Forensics Platform | v0.6.0"
)


st.sidebar.title("Investigation Console")

st.sidebar.caption(
    "Security Operations & Digital Forensics"
)


reports = load_reports()

if not reports:

    st.warning("No investigation reports found.")

    st.code("python -m aegisir.main")

    st.stop()


selected_report = st.sidebar.selectbox(
    "Select investigation",
    reports,
    format_func=lambda path: path.stem
)


try:

    report = load_report(selected_report)

except (OSError, ValueError):

    st.error("Unable to load investigation report.")
    st.stop()


analysis = report.get("forensic_analysis", {})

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

mappings = response.get(
    "mitre_attack", []
)

recommendations = response.get(
    "recommendations", []
)

findings = incident.get("findings", [])

timeline = incident.get("timeline", [])


severity = risk.get(
    "severity", "INFORMATIONAL"
)

risk_score = risk.get("risk_score", 0)

color = SEVERITY_COLORS.get(
    severity, "#94a3b8"
)


st.sidebar.divider()

st.sidebar.write("**Case ID**")

st.sidebar.code(
    analysis.get("evidence_id", "Unknown")
)

st.sidebar.write("**Operating Mode**")

st.sidebar.info("Analyst-assisted investigation")

st.sidebar.write("**Response Mode**")

st.sidebar.success("Recommendation only")


st.subheader("Investigation Overview")


col1, col2, col3, col4, col5 = st.columns(5)


col1.metric(
    "Risk Score",
    f"{risk_score}/100"
)

col2.metric(
    "Severity",
    severity
)

col3.metric(
    "Security Events",
    analysis.get("total_events", 0)
)

col4.metric(
    "Findings",
    incident.get("total_findings", 0)
)

col5.metric(
    "Indicators",
    len(intelligence)
)


st.progress(
    min(max(float(risk_score) / 100, 0), 1)
)


st.markdown(
    f"**Investigation priority:** "
    f"<span style='color:{color}'>"
    f"{severity}</span>",
    unsafe_allow_html=True
)


if risk.get("escalation_required"):

    st.warning(
        "This investigation requires analyst escalation."
    )


st.info(
    "Risk scores are heuristic. Simulated intelligence "
    "may influence the investigation priority."
)


tabs = st.tabs([
    "Overview",
    "Evidence",
    "Timeline",
    "Findings",
    "Threat Intelligence",
    "MITRE ATT&CK",
    "Response",
    "Reports"
])


with tabs[0]:

    st.subheader("Incident Classification")

    st.write(
        "Status:",
        classification.get("status", "UNKNOWN")
    )

    for category in classification.get(
        "categories", []
    ):

        st.write(f"• {category}")

    if classification.get(
        "confirmed_compromise", False
    ):

        st.error("Confirmed compromise")

    else:

        st.info(
            "Compromise has not been independently confirmed."
        )

    left, right = st.columns(2)

    with left:

        st.subheader("Event Distribution")

        statistics = analysis.get(
            "event_statistics", {}
        )

        if statistics:

            st.bar_chart(statistics)

    with right:

        st.subheader("Finding Severity")

        severity_summary = incident.get(
            "severity_summary", {}
        )

        if severity_summary:

            st.bar_chart(severity_summary)


with tabs[1]:

    st.subheader("Forensic Evidence")

    st.write(
        "Evidence ID:",
        analysis.get("evidence_id")
    )

    integrity = analysis.get(
        "integrity_status", "UNKNOWN"
    )

    if integrity == "VERIFIED":

        st.success(
            "Evidence integrity verified at analysis time."
        )

    else:

        st.error(
            f"Evidence integrity status: {integrity}"
        )

    st.caption(
        "This is the recorded integrity result, "
        "not a fresh verification of the evidence."
    )

    col1, col2 = st.columns(2)

    col1.metric(
        "Accepted Events",
        analysis.get("total_events", 0)
    )

    col2.metric(
        "Rejected Events",
        analysis.get("rejected_events", 0)
    )

    st.subheader("Extracted Indicators")

    for category, values in analysis.get(
        "indicators", {}
    ).items():

        st.write(
            category.replace("_", " ").title(),
            values
        )

    errors = analysis.get("parsing_errors", [])

    if errors:

        st.subheader("Parsing Errors")
        st.dataframe(errors, width="stretch")


with tabs[2]:

    st.subheader("Incident Timeline")

    st.metric(
        "Observed Time Span",
        f"{incident.get('incident_duration_seconds', 0)} seconds"
    )

    if timeline:

        event_types = sorted({
            event["event_type"]
            for event in timeline
        })

        selected_types = st.multiselect(
            "Filter event types",
            event_types,
            default=event_types
        )

        filtered_events = [
            event for event in timeline
            if event["event_type"] in selected_types
        ]

        st.dataframe(
            filtered_events,
            width="stretch",
            hide_index=True
        )

    else:

        st.info("No timeline events available.")


with tabs[3]:

    st.subheader("Correlated Security Findings")

    if not findings:

        st.info("No findings available.")

    for finding in findings:

        title = (
            f"[{finding['severity']}] "
            f"{finding['rule_id']} — "
            f"{finding['title']}"
        )

        with st.expander(title, expanded=True):

            st.write(finding.get("description", ""))

            st.write(
                "Confidence:",
                finding.get("confidence", "UNKNOWN")
            )

            st.write(
                "Timestamp:",
                finding.get("timestamp")
            )

            st.write(
                "Related evidence events:",
                finding.get("related_events", [])
            )

            st.json(finding)


with tabs[4]:

    st.subheader("Threat Intelligence")

    if intelligence:

        st.dataframe(
            intelligence,
            width="stretch",
            hide_index=True
        )

    else:

        st.info("No threat intelligence available.")

    st.caption(
        "Reputation data is supporting evidence, "
        "not definitive proof of malicious activity."
    )


with tabs[5]:

    st.subheader("MITRE ATT&CK Mapping")

    for mapping in mappings:

        with st.container(border=True):

            st.markdown(
                f"### {mapping['technique_id']} — "
                f"{mapping['technique_name']}"
            )

            st.write("Tactic:", mapping["tactic"])

            st.write(
                "Mapping status:",
                mapping["mapping_status"]
            )

            st.write(
                "Related rule:",
                mapping["rule_id"]
            )

    if not mappings:

        st.info("No technique mappings available.")


with tabs[6]:

    st.subheader("Incident Response Recommendations")

    st.warning(
        "Recommendations require human approval. "
        "No response actions are automatically executed."
    )

    for number, action in enumerate(
        recommendations, start=1
    ):

        with st.container(border=True):

            st.markdown(
                f"**{number}. {action['action']}**"
            )

            st.write("Phase:", action["phase"])

            st.write(
                "Approval required:",
                action["approval_required"]
            )

            st.write(
                "Execution status:",
                action["execution_status"]
            )

    if not recommendations:

        st.info("No response recommendations available.")


with tabs[7]:

    st.subheader("Investigation Report")

    st.download_button(
        label="Download JSON Investigation Report",
        data=json.dumps(report, indent=4),
        file_name=selected_report.name,
        mime="application/json"
    )

    with st.expander("View raw investigation report"):

        st.json(report)


st.divider()

st.caption(
    "AegisIR | Digital Forensics | Threat Intelligence | "
    "Incident Response | Analyst-Assisted Security Operations"
)