# AegisIR

### Incident Response & Digital Forensics Platform

![Python](https://img.shields.io/badge/Python-3.12-blue)
![Tests](https://img.shields.io/badge/Tests-58%20Passed-brightgreen)
![Docker](https://img.shields.io/badge/Docker-Supported-blue)
![Security](https://img.shields.io/badge/Security-DevSecOps-orange)
![Release](https://img.shields.io/badge/Release-1.0.0--RC-blue)

## Overview

AegisIR is a modular cybersecurity investigation platform designed
to automate forensic evidence processing, incident reconstruction,
threat intelligence enrichment and analyst-assisted incident response.

The project demonstrates practical Security Operations Centre (SOC),
Digital Forensics and Incident Response (DFIR), security automation
and DevSecOps capabilities.

## Core Capabilities

- Forensic evidence acquisition
- SHA-256 evidence integrity verification
- Cryptographically hash-chained custody records
- Evidence tampering detection
- Security log parsing and normalisation
- Indicator extraction
- Incident timeline reconstruction
- Security event correlation
- Offline threat intelligence enrichment
- Optional VirusTotal API integration
- Incident classification and risk assessment
- MITRE ATT&CK technique mapping
- Incident response recommendations
- Interactive investigation dashboard
- Automated JSON and PDF reporting
- Containerised deployment
- Automated security validation

## System Architecture

```text
Security Evidence
        |
Evidence Acquisition
        |
Integrity Verification
        |
Forensic Analysis
        |
Timeline Reconstruction
        |
Security Event Correlation
        |
Threat Intelligence
        |
Incident Classification
        |
MITRE ATT&CK Mapping
        |
Response Recommendations
        |
Dashboard and Forensic Reports
```

## Technology Stack

| Technology | Purpose |
|------------|---------|
| Python 3.12 | Core investigation engine |
| Pydantic | Data validation |
| SHA-256 | Evidence integrity |
| Streamlit | Investigation dashboard |
| ReportLab | PDF reporting |
| VirusTotal | Optional threat intelligence |
| Pytest | Automated testing |
| Docker | Containerisation |
| Docker Compose | Service orchestration |
| GitHub Actions | Continuous integration |
| Bandit | Static application security testing |
| pip-audit | Dependency vulnerability scanning |
| Ruff | Static code analysis |
| Gitleaks | Secret detection |
| Trivy | Container security scanning |

## Project Structure

```text
AegisIR/
├── aegisir/
│   ├── core/
│   ├── evidence/
│   ├── forensics/
│   ├── timeline/
│   ├── intelligence/
│   ├── response/
│   ├── reporting/
│   └── main.py
├── dashboard/
├── samples/
├── tests/
├── .github/workflows/
├── Dockerfile
├── compose.yaml
├── requirements.txt
└── requirements-dev.txt
```

## Local Installation

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Execute an Investigation

```bash
python -m aegisir.main
```

The investigation engine generates structured JSON and PDF reports.

## Launch the Dashboard

```bash
python -m streamlit run dashboard/app.py
```

Access the local dashboard using the address displayed in the terminal.

## Docker Deployment

```bash
docker compose up --build -d
```

Dashboard address:

http://127.0.0.1:8503

The investigation service processes simulated evidence and terminates
after completing the investigation. The dashboard service remains
available to display generated reports.

## Automated Testing

```bash
python -m pytest tests -v
```

The project contains 58 automated tests covering:

- Evidence acquisition
- Evidence integrity verification
- Chain-of-custody validation
- Tampering detection
- Forensic analysis
- Timeline reconstruction
- Security event correlation
- Threat intelligence enrichment
- Incident classification
- Response recommendations
- Dashboard validation
- PDF generation

## Security Design

- Non-root container execution
- Restricted container capabilities
- Read-only dashboard report access
- Evidence verification before analysis
- Environment-based credential management
- External intelligence disabled by default
- Recommendation-only incident response
- Human approval required for remediation

## DevSecOps Pipeline

The GitHub Actions workflow is configured to perform:

- Automated regression testing
- Python source compilation
- Static application security testing
- Dependency vulnerability auditing
- Code quality validation
- Git history secret detection
- Container execution validation
- Container vulnerability scanning
- Security report generation

## Demonstration Scenario

AegisIR processes simulated authentication events involving repeated
failed logins, successful authentication, privilege escalation and
suspicious process activity.

The platform reconstructs the observed timeline, generates potential
security findings, enriches indicators and recommends appropriate
investigation and response actions.

## Limitations

AegisIR is a cybersecurity portfolio and educational research project.

- Security logs and offline intelligence are simulated.
- Risk scores are heuristic rather than calibrated risk probabilities.
- MITRE ATT&CK mappings represent potential adversary behaviour.
- Hash-chained custody records are not independently anchored.
- The dashboard is intended for local use.
- Automated containment and remediation are not implemented.
- Container dependencies may contain unresolved upstream vulnerabilities.
- The platform does not replace certified forensic acquisition tools.

Only authorised evidence should be processed.

## Author

**Osama Ramay**

MSc Cybersecurity and Digital Forensics

Areas of interest:

- Security Operations
- Digital Forensics
- Incident Response
- Cyber Threat Intelligence
- Security Automation
- DevSecOps

## Release Status

Version 1.0.0 Release Candidate

Local functional testing and Docker deployment have been validated.
Remote CI validation and final security review remain outstanding.
