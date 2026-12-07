"""HealthShield — Streamlit healthcare security dashboard.

All data is synthetic (fake patients, fake MRNs). Demo only — no real PHI,
no HIPAA certification or compliance claim.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cli import analyse  # noqa: E402
from src import database as db  # noqa: E402
from src.ehr import DATASETS, USERS  # noqa: E402
from src.hipaa import get_controls  # noqa: E402
from src.splunk_hec import SplunkHECClient  # noqa: E402

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "data" / "healthshield.db"

st.set_page_config(page_title="HealthShield", page_icon="🏥", layout="wide")
st.title("🏥 HealthShield — Healthcare Cybersecurity & HIPAA Monitoring")
st.caption("Synthetic demonstration data only (fake patients, fake MRNs). "
           "Not a compliance certification.")

dataset = st.sidebar.selectbox("Dataset", sorted(DATASETS), index=1)
page = st.sidebar.radio("Page", [
    "Dashboard", "EHR Access", "Alerts", "Incidents", "HIPAA Controls",
    "Access Reviews", "Encryption", "Audit Evidence", "Splunk"])

events, alerts, controls, incidents, encryption, report = analyse(dataset)

if page == "Dashboard":
    k = report["alerts"]
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Events analysed", len(events))
    c2.metric("Alerts", k["total"])
    c3.metric("Critical alerts", k["by_severity"].get("Critical", 0))
    c4.metric("Incidents", len(incidents))
    h = report["hipaa"]
    c1, c2, c3 = st.columns(3)
    c1.metric("HIPAA controls Implemented",
              f"{h['by_status']['Implemented']}/{h['total']}")
    c2.metric("HIPAA controls Partial", h["by_status"]["Partial"])
    c3.metric("Encryption gaps", len(report["encryption_gaps"]))
    if alerts:
        df = pd.DataFrame([{"rule": a.rule_id, "severity": a.severity,
                            "user": a.user_name} for a in alerts])
        st.plotly_chart(px.histogram(df, x="rule", color="severity",
                                     title="Alerts by detection rule"),
                        use_container_width=True)
    st.subheader("HIPAA control status by family")
    fam = pd.DataFrame([
        {"family": f, "implemented": v["implemented"], "total": v["total"]}
        for f, v in h["by_family"].items()])
    st.plotly_chart(px.bar(fam, x="family", y=["implemented", "total"],
                           barmode="group", title="HIPAA controls by family"),
                    use_container_width=True)
    st.info("Demo data: Meridian Community Health (fictional). "
            "No real patient data is used anywhere in this app.")

elif page == "EHR Access":
    st.subheader("EHR access events")
    df = pd.DataFrame([{
        "timestamp": e.timestamp, "user": e.user_name, "role": e.role,
        "department": e.department, "patient": e.patient_mrn,
        "patient_unit": e.patient_department, "action": e.action,
        "result": e.result, "records": e.records_count,
        "ip": e.ip_address} for e in events])
    action = st.selectbox("Filter by action", ["all"] + sorted(df["action"].unique()))
    if action != "all":
        df = df[df["action"] == action]
    st.dataframe(df, use_container_width=True)
    st.write(f"Showing {len(df)} events")

elif page == "Alerts":
    st.subheader("Security alerts")
    if not alerts:
        st.success("No alerts in this dataset.")
    else:
        sev = st.selectbox("Severity", ["all", "Critical", "High", "Medium"])
        rows = [a for a in alerts if sev == "all" or a.severity == sev]
        for a in rows:
            with st.expander(f"[{a.severity}] {a.rule_id} — {a.rule_name} — {a.user_name}"):
                st.write(a.description)
                st.write(f"Time: {a.timestamp} | MITRE: {a.mitre_technique} "
                         f"| Status: {a.status}")
                if st.button("Mark investigating", key=a.alert_id):
                    st.info("In the demo this is session-only; durable triage "
                            "uses the CLI/SQLite workflow (see docs).")

elif page == "Incidents":
    st.subheader("Incidents")
    if not incidents:
        st.success("No incidents in this dataset.")
    for inc in incidents:
        with st.expander(f"[{inc.severity}] {inc.incident_id} — {inc.title}"):
            st.write(inc.description)
            st.write(f"Status: {inc.status} | Category: {inc.category}")
            st.write(f"Breach assessment: {inc.breach_assessment} "
                     "(general information only — not legal advice)")
            st.write(f"Linked alerts: {', '.join(inc.alert_ids)}")

elif page == "HIPAA Controls":
    st.subheader("HIPAA Security Rule control mapping")
    fam = st.selectbox("Family", ["all", "Administrative", "Physical", "Technical"])
    rows = [c for c in controls if fam == "all" or c.family == fam]
    df = pd.DataFrame([{
        "control": c.control_id, "requirement": c.requirement, "name": c.name,
        "status": c.status, "evidence": c.evidence, "gap": c.gap}
        for c in rows])
    st.dataframe(df, use_container_width=True)
    st.warning("This mapping describes the synthetic lab environment. "
               "It is not a compliance certification or audit result.")

elif page == "Access Reviews":
    st.subheader("Quarterly user access reviews")
    from src.access_review import seed_access_reviews
    reviews = seed_access_reviews(USERS)
    df = pd.DataFrame([{
        "review": r.review_id, "user": r.user_name, "role": r.role,
        "department": r.department, "access": r.access_level,
        "reviewer": r.reviewer, "status": r.status, "notes": r.notes}
        for r in reviews])
    st.dataframe(df, use_container_width=True)
    st.write(f"Pending attestation: {sum(1 for r in reviews if r.status == 'pending')}")

elif page == "Encryption":
    st.subheader("Encryption status assessment")
    df = pd.DataFrame([{
        "system": i.system, "data": i.data_type, "at_rest": i.at_rest,
        "at_rest_method": i.at_rest_method, "in_transit": i.in_transit,
        "in_transit_method": i.in_transit_method, "status": i.status}
        for i in encryption])
    st.dataframe(df, use_container_width=True)
    gaps = [i.system for i in encryption if i.status == "Gap"]
    if gaps:
        st.error("Encryption gaps: " + "; ".join(gaps))

elif page == "Audit Evidence":
    st.subheader("Audit evidence management")
    from src.access_review import seed_audit_evidence
    ev = seed_audit_evidence(controls)
    df = pd.DataFrame([{
        "evidence": e.evidence_id, "control": e.control_id, "title": e.title,
        "type": e.evidence_type, "location": e.location,
        "collected": e.collected_at} for e in ev])
    st.dataframe(df, use_container_width=True)
    st.subheader("Remediation recommendations")
    from src.access_review import remediation_recommendations
    for r in remediation_recommendations(controls):
        st.write(f"- **{r['control_id']}** [{r['priority']}] {r['recommendation']}")

elif page == "Splunk":
    st.subheader("Splunk HEC integration")
    hec = SplunkHECClient()
    st.write(f"Mode: **{hec.mode}** (SIMULATED until a connection test succeeds)")
    st.write(f"HEC URL: {hec.url} | Index: health_sec")
    if st.button("Test Splunk connection"):
        ok, msg = hec.test_connection()
        if ok:
            st.success(msg)
        else:
            st.error(msg + " — see docs/SPLUNK_SETUP.md; no Splunk runs here.")
    st.caption("Splunk artefacts (indexes, sourcetypes, 12 SPL queries, "
               "dashboard XML, 3 alerts) are in spl/. They are NOT executed "
               "here — Splunk is not installed in this environment.")
