# Test cases

53 pytest tests in `tests/test_detection.py` (30) and
`tests/test_healthshield.py` (23). Run: `.venv/bin/python -m pytest tests/ -q`

## Detection (test_detection.py)
- Generator: user/patient counts (25/60), MRN format, determinism,
  dataset sizes (409 / 84 / 422), dataset registry.
- HS-01: triggers on cross-unit view; no trigger same-unit, billing,
  pharmacist; dedupes repeat views of the same patient.
- HS-02: triggers at 11 distinct patients/60 min; no trigger at exactly
  10 (boundary); no trigger when spread over hours.
- HS-03: triggers after hours; no trigger for on-call staff or business hours.
- HS-04: triggers on successful action by terminated user; no trigger on
  failed login.
- HS-05: triggers on privileged export ≥50; no trigger on small export or
  non-privileged user.
- HS-06: triggers at 5 failures/10 min; no trigger at 4.
- HS-07: triggers at exactly 50 records; no trigger at 49.
- End-to-end: normal week 0 alerts; incident scenario exactly 20 alerts
  with the expected per-rule counts; mixed week exactly 14; every alert
  has a MITRE technique and a valid severity.

## HIPAA / workflows / reports (test_healthshield.py)
- 30 controls, families 12/6/12, unique IDs, status counts 18/11/1,
  60.0% implemented; technical safeguards cover access control, audit,
  integrity, authentication, transmission security, encryption.
- Access reviews: 24 (one per active user), attest/revoke happy paths,
  attest rejects non-pending.
- Encryption: 8 systems, 2 gaps, EHR database compliant.
- Incidents: 5 from incident alerts, grouped by user, severities from
  worst alert; empty input → no incidents.
- Audit evidence: 30 records; remediation recommendations: 12, ADM-12 High.
- Reports: incident report totals (84 events, 20 alerts, 5 incidents),
  Markdown contains ADM-12, JSON round-trips.
- Database: round-trip insert/count/KPIs in a temp DB.
- Splunk HEC: default SIMULATED, no token; connection test fails cleanly
  with no Splunk running and mode stays SIMULATED; send is a no-op.
- CLI: exit 0 (normal), 1 (incident, "Alerts: 20"), 2 (unknown dataset).
