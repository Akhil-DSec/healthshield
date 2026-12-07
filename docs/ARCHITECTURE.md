# Architecture

![Architecture](architecture.png)

## Components

| Layer | Component | Technology |
|---|---|---|
| Data | Synthetic EHR logs (JSON) | `src/ehr.py`, deterministic seed 42 |
| Detection | 7 rules HS-01–HS-07 | `src/detection.py` (pure Python) |
| Storage | SQLite | `src/database.py` — 9 tables |
| Compliance | HIPAA control mapping (30) | `src/hipaa.py` |
| Workflows | Access reviews, encryption, incidents, audit | `src/access_review.py` |
| Presentation | Dashboard | `app.py` (Streamlit, 9 pages) |
| API | Read-only endpoints | `src/api.py` (FastAPI) |
| SIEM | HEC client + SPL artefacts | `src/splunk_hec.py`, `spl/` |

## Data flow

```
synthetic EHR logs (seed 42)
        │
        ▼
detection engine (7 rules, documented thresholds)
        │
        ├──► alerts (SQLite) ──► incidents (grouped by user)
        │
        ├──► Streamlit dashboard (KPIs, filters, drill-down)
        │
        ├──► FastAPI read-only API (/health /dashboard /alerts /hipaa)
        │
        └──► Splunk HEC (SIMULATED until a live test succeeds)
                index health_sec, sourcetypes health:ehr / health:auth /
                health:incident; 12 SPL queries, 9-panel dashboard, 3 alerts
```

## Design decisions

- **Deterministic data.** Seed 42 everywhere, so every run produces the
  same 409 / 84 / 422 events and the same alert counts. Tests assert exact
  counts.
- **Normal week is clean by design.** Pharmacists and billing/IT roles are
  legitimately cross-unit, so HS-01 applies only to physicians and nurses.
  On-call staff are exempt from after-hours alerts. This keeps the false
  positive rate at zero on the normal dataset — a deliberate design choice,
  not a measured accuracy claim.
- **Thresholds are constants** in `src/detection.py` (10 distinct patients
  / 60 min, 50 records per export, 5 failed logins / 10 min) so a reviewer
  can change one number and re-run the tests.
- **Splunk is optional.** The app works fully offline; the HEC client is
  SIMULATED until a real connection test succeeds in-session.
- **No authentication in the Streamlit app.** Access control is a
  documented limitation; the FastAPI layer is read-only. A production
  deployment would add auth (see FUTURE.md).
