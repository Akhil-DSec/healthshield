# HealthShield — LinkedIn

**Headline addition:** Healthcare Cybersecurity · HIPAA Security Rule ·
Splunk SIEM · Python

**About — project entry:**

HealthShield is my healthcare cybersecurity monitoring platform, built on
synthetic EHR data (fake patients, fake MRNs — no real PHI). It detects
unauthorised access to patient records with 7 rules, maps 30 HIPAA
Security Rule controls, and tracks incidents, access reviews and
encryption status — with Splunk HEC integration and 12 SPL queries.

**What it does:**
- 7 detection rules: out-of-unit access, bulk access, after-hours,
  terminated-employee access, privileged anomalies, failed-login bursts,
  bulk PHI export — 20 alerts from 84 events in the incident scenario,
  0 on the normal week
- 30 HIPAA controls (Administrative / Physical / Technical) with status,
  evidence and remediation for every gap
- Incident workflow with a four-factor breach risk assessment
- Streamlit dashboard + read-only FastAPI + CLI
- 53 pytest tests passing

**Honest framing:** a laboratory demonstration. No HIPAA certification or
compliance is claimed, and the Splunk queries are documented as untested
until run on a real trial.

**Skills:** Python, Streamlit, FastAPI, SQLite, Splunk, SPL, HIPAA
Security Rule, Incident Response, MITRE ATT&CK, pytest
