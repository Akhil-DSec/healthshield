# Ownership

HealthShield was built by Akhil Reddy Bade as a portfolio project in December 2026.

## What I built
- Synthetic EHR log generator (deterministic, seed 42): 25 users, 60
  patients, 3 datasets.
- 7 detection rules (HS-01–HS-07) with documented thresholds and MITRE
  ATT&CK mappings.
- HIPAA Security Rule mapping: 30 controls across Administrative, Physical
  and Technical safeguards, each with status, evidence reference and gap.
- Access review workflow, encryption assessment, incident grouping,
  audit evidence and remediation recommendations.
- Streamlit dashboard (9 pages), read-only FastAPI, CLI with exit codes.
- Splunk HEC client (stdlib only) + 12 SPL queries, dashboard XML, 3 alerts.
- 53 pytest tests.

## What I verified (and how)
- `pytest tests/ -q` → 53 passed in 0.47s.
- CLI on all three datasets → 0 / 20 / 14 alerts (exact counts recorded
  in `docs/TEST_RESULTS.md`).
- Streamlit smoke test → HTTP 200.
- FastAPI `/health`, `/dashboard`, `/alerts`, `/hipaa` → live JSON verified.
- Splunk failure path verified: dummy token, no Splunk → connection
  refused, mode stays SIMULATED, no crash.

## What I did NOT do
- No real patient data, no real incidents, no real Splunk run.
- No claim of HIPAA compliance or certification.
- Dashboard screenshots in `docs/screenshots/` are real captures from
  the live Streamlit app (2026-12-07).

## How to verify my work
1. `pip install -r requirements.txt`
2. `python -m pytest tests/ -q`
3. `python cli.py incident_scenario`
4. `streamlit run app.py`
