# HealthShield — Interview preparation

GitHub description: **HealthShield — healthcare cybersecurity and HIPAA
monitoring on synthetic EHR data: 7 detection rules, 30-control HIPAA
Security Rule mapping, incident workflow, Splunk HEC + 12 SPL queries.
53 tests passing.**

## 2-minute recruiter explanation

"HealthShield is a healthcare security monitoring platform I built on
synthetic EHR data — fake patients, fake MRNs, no real PHI. It ingests
EHR access logs and runs seven detection rules: out-of-unit record access,
bulk access, after-hours access, terminated-employee access, privileged
account anomalies, failed-login bursts, and bulk PHI export. On the
incident dataset it raises 20 alerts from 84 events, grouped into
5 incidents. It also maps 30 HIPAA Security Rule controls across the
administrative, physical and technical safeguards, tracks access reviews
and encryption status, and can forward events to Splunk over HEC. I
verified it with 53 pytest tests, a Streamlit smoke test, and live
FastAPI checks. It's a lab demonstration — I don't claim HIPAA compliance
or any real incident experience."

## 5-minute technical demonstration

1. **Data** — `python cli.py incident_scenario`: 84 synthetic events,
   deterministic seed 42, three datasets (normal 409 events / 0 alerts,
   incident 84 / 20 alerts, mixed 422 / 14 alerts).
2. **Detection** — walk through HS-01: a Cardiology nurse viewing 12
   Oncology records triggers out-of-unit alerts; HS-02 fires because 11
   distinct patients in 60 minutes exceeds the threshold of 10. Show the
   thresholds as constants in `src/detection.py`.
3. **Dashboard** — Streamlit: KPIs, alerts by rule chart, HIPAA control
   status by family (18/30 Implemented), encryption gaps.
4. **HIPAA** — open `src/hipaa.py`: 30 controls with 45 CFR 164 citations;
   ADM-12 (access termination) is Not Implemented — the terminated-user
   scenario is the evidence.
5. **Splunk** — `spl/queries/q02_out_of_unit_access.spl`, HEC client
   SIMULATED by default, REAL only after a live test; explain what remains
   to test on a trial.
6. **Tests** — `pytest tests/ -q`: 53 passed; boundary tests at exactly
   10 patients and 50 records.

## 30 technical Q&A

**1. What problem does HealthShield solve?**
It demonstrates how a healthcare security team monitors EHR access for
insider abuse and tracks HIPAA Security Rule controls — on synthetic data.

**2. Why synthetic data?**
Real PHI cannot be used in a portfolio. All patients, staff and MRNs are
invented; the generator is deterministic (seed 42) so results reproduce.

**3. What are the 7 detection rules?**
HS-01 out-of-unit, HS-02 bulk access, HS-03 after-hours, HS-04 terminated
employee, HS-05 privileged anomaly, HS-06 failed-login burst, HS-07 bulk
PHI export.

**4. How does HS-01 work?**
A physician or nurse viewing a patient whose treating unit differs from
the user's department fires one alert per distinct patient. Billing, IT,
admin and pharmacists are excluded — their work legitimately spans units.

**5. Why are pharmacists excluded from HS-01?**
Medication review legitimately spans units. Including them produced 15
false alerts on the normal dataset; excluding them is a documented
role-scoping decision, and the test suite pins it.

**6. What is the HS-02 threshold and why?**
More than 10 distinct patients in 60 minutes. Normal clinical work in the
synthetic data stays under 6 per hour; the snooping burst hits 12–14.

**7. How do you avoid false positives on the normal dataset?**
Role scoping (HS-01), on-call exemption (HS-03), thresholds above normal
volumes, and a deterministic normal dataset that the test suite asserts
produces 0 alerts.

**8. What MITRE ATT&CK techniques are mapped?**
T1078 Valid Accounts (access abuse), T1005 Data from Local System (bulk
access), T1110.001 Brute Force (login burst), T1041 Exfiltration Over C2
Channel (bulk export).

**9. How are alerts grouped into incidents?**
`incidents_from_alerts` groups by user; severity is the worst alert
severity for that user. Incident scenario: 5 incidents from 20 alerts.

**10. What is the HIPAA Security Rule structure?**
45 CFR Part 164, Subpart C: Administrative (§164.308), Physical
(§164.310), Technical (§164.312) safeguards.

**11. How many controls and what is the status?**
30 controls: 12 Administrative, 6 Physical, 12 Technical. 18 Implemented,
11 Partial, 1 Not Implemented (60% implemented).

**12. Which control is Not Implemented and why?**
ADM-12 Access Termination — no automated deprovisioning; the terminated-
employee scenario (Mike Ross) is the evidence for the gap.

**13. What are the three technical safeguard areas you check?**
Access control, audit controls, integrity controls, authentication and
transmission security — TEC-01…TEC-12 cover all of them.

**14. What is a BAA and where does it appear?**
A Business Associate Agreement (ADM-09, §164.308). In this lab one vendor
BAA renewal is unsigned — a Partial control.

**15. How do access reviews work?**
One quarterly review per active user (24). Status pending → attested or
revoked; the transition is guarded so a non-pending review cannot be
re-attested. 5 are pending by design.

**16. What does the encryption assessment cover?**
8 systems, at-rest and in-transit status. 2 gaps: legacy file share
(unencrypted at rest) and 4 of 22 tablets without MDM encryption.

**17. How does the breach assessment workflow work?**
Four-factor risk assessment (nature/extent of PHI, who received it,
whether it was actually acquired/viewed, mitigation). It is general
information only — the Privacy Officer and counsel decide.

**18. What is the Splunk integration?**
A stdlib-urllib HEC client posting to index `health_sec` with sourcetypes
`health:ehr`, `health:auth`, `health:incident`. Mode is SIMULATED until a
connection test succeeds in-session.

**19. Why is the mode SIMULATED by default?**
So the app never pretends to be connected. REAL is only set after a
successful `test_connection()` in the current process.

**20. What SPL queries did you write?**
12: failed logins, out-of-unit access, bulk access, bulk export,
terminated-user access, after-hours, privileged activity, top viewers,
exports by department, login bursts, access by IP, daily trend.

**21. What does the Splunk dashboard contain?**
9 panels: alerts by rule, failed logins, out-of-unit count, bulk exports,
daily trend, top viewers, after-hours, privileged activity, access by IP.

**22. What are the 3 Splunk alerts?**
Terminated-user access, bulk PHI export (≥50 records), failed-login burst
(≥5 in 10 min).

**23. Have the SPL queries been run?**
No — Splunk is not installed here. That is documented in `spl/README.md`
with exact steps to test them on a trial.

**24. What is the database schema?**
SQLite, 9 tables: users, patients, events, alerts, incidents,
hipaa_controls, access_reviews, encryption, audit_evidence.

**25. What does the FastAPI expose?**
Read-only: `/health`, `/dashboard`, `/alerts`, `/incidents`, `/hipaa`,
`/splunk`.

**26. What are the CLI exit codes?**
0 = no alerts, 1 = alerts found, 2 = error (e.g. unknown dataset).

**27. How do you test boundary conditions?**
Tests assert HS-02 does not fire at exactly 10 patients, HS-07 does not
fire at 49 records, HS-06 does not fire at 4 failed logins.

**28. What did you learn building this?**
Role scoping matters more than thresholds: the first version flagged a
pharmacist 15 times. Detection design is about knowing legitimate
workflows, not just writing rules.

**29. What would you do next?**
Run the SPL in a real Splunk trial, add authentication, persist triage
state, and feed terminated users from HR.

**30. What are you explicitly NOT claiming?**
No HIPAA certification or compliance, no real incidents, no measured
detection accuracy, no production deployment, no real Splunk execution.
