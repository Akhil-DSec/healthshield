# HealthShield — Healthcare Cybersecurity and HIPAA Compliance

[![Tests](https://github.com/Akhil-DSec/healthshield/actions/workflows/tests.yml/badge.svg)](https://github.com/Akhil-DSec/healthshield/actions/workflows/tests.yml)

A healthcare information security monitoring platform for a fictional
community health system ("Meridian Community Health"). It ingests synthetic
EHR access logs, detects unauthorised access to synthetic patient records,
maps controls to the HIPAA Security Rule, tracks incidents and audit
evidence, and can forward events to Splunk via HEC.

> **All patient data is synthetic and invented** (fake names, fake MRNs
> such as `MRN-100001`). No real PHI is used anywhere.
> **This project does NOT claim HIPAA certification or actual compliance.**
> It is a laboratory demonstration of monitoring, detection and control
> mapping. Compliance can only be determined by a qualified assessment of
> a real environment.

## Dashboard & Architecture

![HealthShield dashboard](docs/screenshots/dashboard.png)

![HealthShield architecture](docs/architecture.png)

The dashboard (Streamlit, 9 pages) shows live alert, incident and HIPAA
control status from the SQLite store; the architecture diagram shows the
data flow from synthetic EHR log generation through detection, HIPAA
control mapping and Splunk forwarding. Additional screenshots are in
`docs/screenshots/`.

## What it does

- **EHR access monitoring** — synthetic EHR logs (logins, record views,
  exports, prints, admin actions) for 25 staff and 60 patients across
  5 clinical units.
- **Detection (7 rules, HS-01–HS-07)** — out-of-unit record access, bulk
  record access, after-hours access, terminated-employee access,
  privileged-account anomalies, failed-login bursts, bulk PHI export.
  MITRE ATT&CK mappings included (T1078, T1005, T1110.001, T1041).
- **HIPAA Security Rule mapping** — 30 controls: 12 Administrative,
  6 Physical, 12 Technical (access control, audit controls, integrity,
  authentication, transmission security, encryption).
- **Access reviews** — quarterly attestation workflow (pending → attested
  / revoked).
- **Encryption assessment** — at-rest and in-transit status for 8 systems.
- **Incident tracking** — alerts grouped into incidents with a breach
  risk-assessment workflow (general information only, not legal advice).
- **Audit evidence** — one evidence record per control, plus remediation
  recommendations for every open gap.
- **Splunk integration** — stdlib HEC client (SIMULATED by default; REAL
  only after a successful in-session connection test), 12 SPL queries,
  9-panel dashboard XML, 3 saved-search alerts. Splunk is **not**
  installed here; see `docs/SPLUNK_SETUP.md` and `spl/README.md`.

## Verified results

| Dataset | Events | Alerts | Breakdown |
|---|---|---|---|
| normal_week | 409 | 0 | — |
| incident_scenario | 84 | 20 | 5 Critical, 14 High, 1 Medium |
| mixed_week | 422 | 14 | 1 Critical, 13 High |

- **53 pytest tests pass** (0.47s)
- Streamlit smoke test: **HTTP 200**
- FastAPI `/health`, `/dashboard`, `/alerts`, `/hipaa` verified live
- HIPAA controls: **18/30 Implemented, 11 Partial, 1 Not Implemented (60%)**
- Encryption gaps: 2 (legacy file share, 4/22 tablets unencrypted)

Incident scenario alerts: HS-01 out-of-unit ×12 (Carla Chen, Cardiology
nurse viewing Oncology records), HS-02 bulk access ×1, HS-07 bulk PHI
export ×2 (87 and 120 records), HS-04 terminated employee ×2 (Mike Ross),
HS-06 failed-login burst ×1 (6 failures), HS-03 after-hours ×1,
HS-05 privileged anomaly ×1.

## QA, Rule Tuning, and Edge-Case Resolution

Testing caught three defects during development; each was diagnosed,
fixed, and re-verified against all three datasets. Full detail is in
`DEVELOPMENT_LOG.md`.

| Issue found | Root cause | Fix | Verification |
|---|---|---|---|
| First CLI run crashed (`IndexError` in `_normal_day`) | Pharmacist users have no patient unit | Non-clinical departments mapped to a real unit | CLI runs clean on all datasets |
| Normal week produced 15 HS-01 alerts | Pharmacists legitimately review records across units (medication review) | HS-01 scope narrowed to physicians and nurses only | Normal week: 0 alerts |
| HS-02 did not fire on the incident scenario | 14 patients over 2 hours = 8 per 60-min window, below the 10-patient threshold | Snooping burst tightened to 4-minute spacing (14 patients in 56 minutes) in the incident and mixed datasets | Incident scenario: HS-02 fires once, as designed |

After fixes: normal 0 alerts, incident 20 alerts, mixed 14 alerts — all
matching the design exactly, with 53 pytest tests passing.

## Known Limitations & Production Considerations

- **Deterministic burst datasets.** The incident and mixed datasets use
  fixed, deterministic bursts to verify rule thresholds and prevent
  regressions in CI. In production, low-and-slow evasion below these
  thresholds would not be caught; that requires rolling baselines,
  stateful entity risk scoring, or UEBA.
- **Splunk integration is validated, not live-tested.** The `.conf`
  files, SPL queries, dashboard XML and HEC client are validated for
  schema/syntax and safe fallback behaviour (SIMULATED mode; the app
  does not crash when Splunk is unreachable). Live verification against
  Splunk Enterprise (e.g. Docker) is still outstanding — see
  `docs/SPLUNK_SETUP.md` for setup steps and placeholders.
- **Rule thresholds are chosen constants**, not tuned on real data. No
  precision, recall or false-positive rate is claimed; the normal
  dataset producing 0 alerts is a design property of the synthetic data,
  not a measured accuracy.
- **No authentication.** The Streamlit app has no login; the FastAPI is
  read-only. Do not expose either to a network.
- **Single-node SQLite.** No multi-user concurrency, and the dashboard's
  "Mark investigating" triage action is session-only; durable case
  management uses the CLI/SQLite workflow.
- **Breach assessment is a workflow aid only.** It does not decide
  whether a breach occurred — that is the Privacy Officer / counsel's job.

## Quick start

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python cli.py incident_scenario        # analyse a dataset
.venv/bin/python cli.py normal_week --format json
.venv/bin/python scripts/seed_data.py            # build data/healthshield.db
.venv/bin/streamlit run app.py                   # dashboard on :8501
.venv/bin/uvicorn src.api:app --port 8507        # read-only API
.venv/bin/python -m pytest tests/ -q             # 53 tests
```

## Repository layout

```
app.py                  Streamlit dashboard (9 pages)
cli.py                  CLI analysis (exit 0/1/2)
src/                    models, database, ehr, detection, hipaa,
                        access_review, incidents/audit, reports,
                        splunk_hec, api
scripts/                seed_data, generate_sample_data, make_diagrams
data/                   normal_week / incident_scenario / mixed_week (JSON)
spl/                    indexes.conf, sourcetypes.conf, 12 SPL queries,
                        dashboard XML, 3 alerts
docs/                   architecture, install, technical, tests, limits,
                        playbooks
tests/                  53 pytest tests
```

## Documentation

- `docs/ARCHITECTURE.md` — design and data flow
- `docs/INSTALLATION.md` — setup steps
- `docs/TECHNICAL.md` — detection rules, thresholds, schema
- `docs/TEST_CASES.md` / `docs/TEST_RESULTS.md` — tests and real outputs
- `docs/LIMITATIONS.md` — limitations and scope
- `docs/SPLUNK_SETUP.md` — Splunk trial setup (not tested here)
- `docs/playbooks/` — snooping, bulk export, terminated-user, breach assessment
- `DEVELOPMENT_LOG.md` — build log, including issues found and fixed
- `docs/OWNERSHIP.md` — what was built, tested and verified

## Author

Akhil Reddy Bade — see `docs/OWNERSHIP.md` for what was built, tested and verified. Contact: akhil.cyg@gmail.com.
