# Limitations

- **No real PHI.** All patients, staff, MRNs and events are synthetic.
  Nothing here can be used to assess a real healthcare environment.
- **No HIPAA certification or compliance claim.** The 30-control mapping
  describes the fictional lab only. A real compliance determination needs
  a qualified assessor and real evidence.
- **No Splunk executed.** The 12 SPL queries, dashboard XML and 3 alerts
  are configurations only. They have never run against Splunk.
  See `spl/README.md` and `docs/SPLUNK_SETUP.md`.
- **Detection is rule-based, not measured.** Thresholds (10 patients/60
  min, 50 records, 5 failures/10 min) are chosen constants, not tuned on
  real data. No precision, recall or false-positive rate is claimed —
  the normal dataset producing 0 alerts is a design property of the
  synthetic data, not a measured accuracy.
- **No authentication.** The Streamlit app has no login; the FastAPI is
  read-only. Do not expose either to a network.
- **Dashboard triage is session-only.** The "Mark investigating" button
  does not persist; durable case management uses the CLI/SQLite workflow.
- **Breach assessment is a workflow aid only.** It does not decide
  whether a breach occurred — that is the Privacy Officer / counsel's job.
- **No genuine dashboard screenshot.** The headless VM cannot render one;
  the user must run the app locally and screenshot it (see
  `docs/screenshots/README.md` — to be added by the user on their PC).
- **Single-node SQLite.** No multi-user concurrency, no audit log of who
  changed what in the app itself.
