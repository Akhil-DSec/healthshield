# HealthShield — Splunk artefacts

**Status: NOT TESTED HERE.** No Splunk instance is installed in this
environment and no SPL query, dashboard or alert in this folder has been
executed. These files are configurations to load into a Splunk Enterprise
trial (60 days, 500 MB/day, no credit card) and test there.

## Index and sourcetypes
- Index: `health_sec` (see `indexes.conf`)
- Sourcetypes: `health:ehr` (EHR access logs), `health:auth`
  (authentication events), `health:incident` (alerts/incidents)
  — see `sourcetypes.conf`

## Ingestion
1. Create index `health_sec` (Settings → Indexes).
2. Enable HEC (Settings → Data Inputs → HTTP Event Collector), create a
   token with default index `health_sec`.
3. Set `SPLUNK_HEC_URL` / `SPLUNK_HEC_TOKEN` and use HealthShield's
   Splunk page → Test Splunk connection, or upload
   `data/*.json` as file inputs (sourcetype `health:ehr`).
4. Field extractions: JSON KV mode extracts `user_id`, `user_name`,
   `role`, `department`, `patient_mrn`, `patient_department`, `action`,
   `result`, `records_count`, `ip_address` automatically.

## Queries
`queries/` holds 12 SPL searches (q01–q12), each with a comment header
describing purpose and expected output on the synthetic datasets.

## Dashboard and alerts
- `dashboards/healthshield_dashboard.xml` — Simple XML dashboard
  (9 panels: alert trend, alerts by rule, top users, out-of-unit access,
  bulk exports, after-hours, failed logins, HIPAA gap summary, incidents).
- `alerts/alerts.conf` — 3 saved-search alerts (terminated-user access,
  bulk PHI export, failed-login burst).

## What remains to test (on a real Splunk trial)
- Ingest `data/incident_scenario.json` and confirm event counts match
  the CLI output.
- Run q01–q12 and compare results with `docs/TEST_RESULTS.md`.
- Verify the dashboard renders and the 3 alerts fire on the incident data.
- Take screenshots and save them under `docs/screenshots/` with date
  and Splunk version.
