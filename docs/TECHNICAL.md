# Technical documentation

## Synthetic data
- 25 users (physicians, nurses, billing, IT admins, pharmacist, admin),
  60 patients across ER / Cardiology / Oncology / Pediatrics / Radiology.
- Patients: fake names, MRN-100001…MRN-100060, birth years 1945–2019.
- Generator: `src/ehr.py`, `random.Random(42)` — deterministic.
- Datasets: `normal_week` (409 events, 7 days), `incident_scenario`
  (84 events, 1 day + injected abuse), `mixed_week` (422 events).

## Detection rules

| Rule | Name | Threshold | Severity | MITRE |
|---|---|---|---|---|
| HS-01 | Out-of-unit record access | physician/nurse views another unit's patient | High | T1078 |
| HS-02 | Bulk record access | >10 distinct patients in 60 min | High | T1005 |
| HS-03 | After-hours access | 22:00–05:00, not on call | Medium | T1078 |
| HS-04 | Terminated employee access | any successful action by terminated user | Critical | T1078 |
| HS-05 | Privileged account anomaly | privileged export ≥50 records, or after-hours admin action | Critical | T1078 |
| HS-06 | Failed login burst | ≥5 failures in 10 min | High | T1110.001 |
| HS-07 | Bulk PHI export | single export ≥50 records | Critical | T1041 |

## Database schema (SQLite, 9 tables)
`users, patients, events, alerts, incidents, hipaa_controls,
access_reviews, encryption, audit_evidence` — see `src/database.py`.

## HIPAA mapping
30 controls: Administrative 12 (ADM-01…12), Physical 6 (PHY-01…06),
Technical 12 (TEC-01…12), each mapped to a 45 CFR 164 citation
(§164.308 / §164.310 / §164.312). Status: 18 Implemented, 11 Partial,
1 Not Implemented. See `src/hipaa.py`.

## Access reviews
One quarterly review per active user (24). 5 pending attestation by
design; attestation is a state transition (pending → attested/revoked)
with a guard against re-attesting.

## Encryption assessment
8 systems, at-rest and in-transit status. 2 gaps: legacy file share
(unencrypted at rest), tablets (18/22 MDM-encrypted).

## Splunk
- HEC client `src/splunk_hec.py`: stdlib urllib, SIMULATED default, REAL
  only after `test_connection()` succeeds in-session.
- Index `health_sec`; sourcetypes `health:ehr`, `health:auth`,
  `health:incident`.
- 12 SPL queries in `spl/queries/` (q01–q12), 9-panel dashboard XML,
  3 saved-search alerts. None executed here — see `spl/README.md`.

## CLI
`cli.py <dataset> [--format console|json|markdown] [--db PATH]`
Exit codes: 0 no alerts, 1 alerts found, 2 error (unknown dataset).

## API (read-only)
`GET /health`, `/dashboard`, `/alerts?severity=&limit=`,
`/incidents`, `/hipaa?family=`, `/splunk`.
