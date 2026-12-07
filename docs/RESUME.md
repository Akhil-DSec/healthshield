# HealthShield — Resume

**HealthShield — Healthcare Cybersecurity and HIPAA Compliance**
Python, Streamlit, FastAPI, SQLite, Splunk HEC, SPL, pytest | Synthetic lab

- Built a healthcare security monitoring platform on deterministic synthetic
  EHR data (25 staff, 60 patients, 3 datasets) that ingests access logs and
  runs 7 detection rules — out-of-unit access, bulk access, after-hours
  access, terminated-employee access, privileged anomalies, failed-login
  bursts and bulk PHI export — producing 20 alerts from 84 events in the
  incident scenario and 0 alerts on the 409-event normal week.
- Mapped 30 HIPAA Security Rule controls (12 Administrative, 6 Physical,
  12 Technical, each with a 45 CFR 164 citation) with implementation status
  and evidence references; 18 Implemented, 11 Partial, 1 Not Implemented,
  with a remediation recommendation for every open gap.
- Implemented incident grouping (20 alerts into 5 incidents by user),
  a four-factor breach risk-assessment workflow, quarterly access-review
  attestation (24 reviews, 5 pending) and an encryption assessment across
  8 systems identifying 2 gaps.
- Integrated Splunk via a standard-library HEC client (SIMULATED by
  default, REAL only after a successful in-session connection test) with
  index `health_sec`, 3 sourcetypes, 12 SPL queries, a 9-panel dashboard
  and 3 saved-search alerts; documented the untested trial steps.
- Built a 9-page Streamlit dashboard and a read-only FastAPI
  (`/health`, `/dashboard`, `/alerts`, `/hipaa`) plus a CLI with exit
  codes 0/1/2; verified Streamlit HTTP 200 and live API responses.
- Wrote 53 pytest tests (0.47s) covering every rule's trigger, non-trigger
  and boundary cases (10 patients, 50 records, 5 failed logins) and the
  exact end-to-end alert counts per dataset; documented two real bugs
  found and fixed during development.

> All data is synthetic (fake patients, fake MRNs). No HIPAA certification
> or compliance is claimed; no real incidents or Splunk executions are
> claimed.
