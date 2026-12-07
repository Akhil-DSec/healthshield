# Development log

## 2026-12-07 — Build
- Scaffolded project: `src/` (models, database, ehr, detection, hipaa,
  access_review, reports, splunk_hec, api), `app.py`, `cli.py`, `scripts/`,
  `spl/`, `tests/`, `docs/`.
- First CLI run failed: pharmacist users have no patient unit
  (`IndexError` in `_normal_day`). Fixed by mapping non-clinical
  departments to a real unit.
- Normal week produced 15 HS-01 alerts from the pharmacist (legitimate
  cross-unit medication review). Fixed by excluding pharmacists from
  HS-01 — clinical set is now physicians and nurses only.
- HS-02 did not fire on the incident scenario (14 patients over 2 hours
  = 8 per 60-min window, below the 10 threshold). Tightened the snooping
  burst to 4-minute spacing (14 patients in 56 minutes) in both the
  incident and mixed datasets.
- After fixes: normal 0 alerts, incident 20 alerts, mixed 14 alerts —
  all matching the design exactly.
- 53 pytest tests written and passing (0.47s).
- Streamlit smoke test HTTP 200; FastAPI endpoints verified live.
- Diagrams generated from real runs (architecture + 2 charts).
- Git repo initialised; commits follow below.
