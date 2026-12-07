# Splunk setup — connecting HealthShield to a real Splunk (Windows)

> **Status: NOT TESTED HERE.** No Splunk instance exists in this
> environment and no Splunk account exists here. Every step below must be
> run on your own PC. Until then HealthShield runs in **SIMULATED** mode.

## What you need
- A Splunk account (free, needed to download Splunk).
- Splunk Enterprise trial: **60 days, 500 MB/day, no credit card**, then
  converts to Splunk Free (no alerting — do alert demos inside 60 days).

## Step 1 — Install Splunk
1. Create an account at https://www.splunk.com, download Splunk Enterprise.
2. Install with defaults (Splunk Web on http://localhost:8000). Record the
   admin credentials.

## Step 2 — Create the index
Settings → Indexes → New Index → name `health_sec` (matches
`spl/indexes.conf`).

## Step 3 — Enable HEC and create a token
1. Settings → Data Inputs → HTTP Event Collector → Global Settings:
   All Tokens Enabled, Default Index `health_sec`, port 8088.
2. New Token: name `healthshield`, sourcetype `health:ehr`, allowed/default
   index `health_sec`. Copy the token — it is shown once. Treat it like a
   password and never paste it into chat.

## Step 4 — Set environment variables (PowerShell)
```powershell
$env:SPLUNK_HEC_URL="https://localhost:8088"
$env:SPLUNK_HEC_TOKEN="paste-your-token-here"
streamlit run app.py
```
Open the **Splunk** page and press **Test Splunk connection**. Success
flips the mode to REAL.

## Step 5 — Ingest the sample data
Upload `data/incident_scenario.json` as a file input with sourcetype
`health:ehr` (index `health_sec`), then run the queries in `spl/queries/`
(q01–q12) and compare with `docs/TEST_RESULTS.md` (expect 20 alerts'
worth of underlying events: 84 events, 12 out-of-unit views, 2 bulk
exports, 6 failed logins).

## Step 6 — Load the dashboard and alerts
- Dashboard: import `spl/dashboards/healthshield_dashboard.xml`.
- Alerts: create the 3 saved searches from `spl/alerts/alerts.conf`
  (terminated-user access, bulk PHI export, failed-login burst).
- Take screenshots and save them under `docs/screenshots/` with the date
  and Splunk version.

## Troubleshooting
| Symptom | Likely cause | Fix |
|---|---|---|
| connection refused | Splunkd not running / wrong port | Start the Splunk service; check port 8088 |
| HTTP 403 | Token wrong, disabled, or HEC off | Re-copy token; check Global Settings |
| Events not in `health_sec` | Index missing or token default differs | Create the index; check token settings |
| Page stays SIMULATED | App restarted — REAL is per-session | Press Test again after each restart |
