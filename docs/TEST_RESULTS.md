# Test results

All results below are real outputs from this machine (2026-12-07).
Nothing here is estimated or fabricated.

## pytest — 53 passed in 0.47s

```
$ .venv/bin/python -m pytest tests/ -q
.....................................................  [100%]
53 passed in 0.47s
```

## CLI — all three datasets

```
$ .venv/bin/python cli.py normal_week
Dataset: normal_week
Events analysed: 409
Alerts: 0
Incidents: 0
HIPAA controls: 18/30 Implemented, 11 Partial, 1 Not Implemented
Encryption gaps: ['File server — legacy share', 'Mobile devices (tablets)']
exit code 0

$ .venv/bin/python cli.py incident_scenario
Dataset: incident_scenario
Events analysed: 84
Alerts: 20
  by severity: {'High': 14, 'Critical': 5, 'Medium': 1}
  by rule: {'HS-01': 12, 'HS-02': 1, 'HS-07': 2, 'HS-04': 2,
            'HS-06': 1, 'HS-03': 1, 'HS-05': 1}
Incidents: 5
exit code 1

$ .venv/bin/python cli.py mixed_week
Dataset: mixed_week
Events analysed: 422
Alerts: 14
  by severity: {'High': 13, 'Critical': 1}
  by rule: {'HS-01': 12, 'HS-02': 1, 'HS-07': 1}
Incidents: 2
exit code 1
```

## Streamlit smoke test — HTTP 200

```
$ .venv/bin/streamlit run app.py --server.port 8506 --server.headless true
Local URL: http://localhost:8506
$ curl -s -o /dev/null -w "%{http_code}" http://localhost:8506/
200
```

## FastAPI smoke test — live

```
GET /health    -> {"status":"ok","app":"healthshield","splunk":"SIMULATED"}
GET /dashboard -> {"events":84,"alerts":20,"open_alerts":20,"critical_alerts":5,
                   "incidents":5,"open_incidents":5,"controls_implemented":18,
                   "controls_total":30,"controls_partial":11,
                   "controls_missing":1,"reviews_pending":5,"encryption_gaps":2}
GET /alerts    -> 20 alert records (severity filter verified)
GET /hipaa?family=Technical -> 12 technical controls
```

## Splunk HEC failure path — verified

With a dummy token and no Splunk running, `test_connection()` returns
`(False, "Connection failed: ...")`, mode stays SIMULATED, the app does
not crash. Covered by test `test_splunk_test_connection_fails_without_splunk`.

## Diagrams — generated from real runs
- `docs/architecture.png` (77 KB)
- `docs/screenshots/alerts-by-rule.png` (incident scenario, real counts)
- `docs/screenshots/hipaa-controls-by-status.png` (18/11/1, real counts)
