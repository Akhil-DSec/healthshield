# Future improvements

1. Run the 12 SPL queries, dashboard and 3 alerts in a real Splunk
   Enterprise trial; record results and screenshots.
2. Add authentication (role-based: analyst, privacy officer, auditor)
   to Streamlit and FastAPI.
3. Persist alert triage state (open → investigating → closed) in SQLite
   from the dashboard.
4. Add a terminated-users lookup feed (HR) so HS-04 works from live data.
5. Add DLP/proxy evidence to the bulk-export playbook (did data leave?).
6. Add MFA status per user to the authentication assessment (TEC-08).
7. Add a second dataset family: imaging (PACS) and pharmacy dispensing logs.
8. Add PostgreSQL option alongside SQLite.
9. Add PDF report export (reportlab is already a dependency).
10. Add unit-based access scoping enforcement simulation in the EHR
    (TEC-01 remediation).
