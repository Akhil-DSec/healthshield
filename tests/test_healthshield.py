"""Tests: HIPAA controls, access reviews, encryption, incidents, audit,
reports, database, Splunk HEC client, CLI."""
from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.access_review import (  # noqa: E402
    attest_review, incidents_from_alerts, remediation_recommendations,
    revoke_review, seed_access_reviews, seed_audit_evidence, seed_encryption,
    encryption_summary)
from src.database import count, dashboard_kpis, init_db, insert_controls  # noqa: E402
from src.detection import run_all_detection  # noqa: E402
from src.ehr import USERS, generate_incident_scenario, generate_normal_week  # noqa: E402
from src.hipaa import control_summary, get_controls, open_gaps  # noqa: E402
from src.reports import build_report, to_json, to_markdown  # noqa: E402
from src.splunk_hec import SplunkHECClient  # noqa: E402


# ---- HIPAA ----
def test_control_total_and_families():
    controls = get_controls()
    assert len(controls) == 30
    fams = {c.family for c in controls}
    assert fams == {"Administrative", "Physical", "Technical"}
    counts = {}
    for c in controls:
        counts[c.family] = counts.get(c.family, 0) + 1
    assert counts == {"Administrative": 12, "Physical": 6, "Technical": 12}


def test_control_ids_unique_and_prefixed():
    controls = get_controls()
    ids = [c.control_id for c in controls]
    assert len(set(ids)) == 30
    assert all(i.startswith(("ADM-", "PHY-", "TEC-")) for i in ids)


def test_control_summary_counts():
    s = control_summary(get_controls())
    assert s["total"] == 30
    assert s["by_status"] == {"Implemented": 18, "Partial": 11, "Not Implemented": 1}
    assert s["implemented_pct"] == 60.0
    assert s["by_family"]["Administrative"]["total"] == 12
    assert s["by_family"]["Physical"]["total"] == 6
    assert s["by_family"]["Technical"]["total"] == 12


def test_open_gaps_are_non_implemented():
    gaps = open_gaps(get_controls())
    assert len(gaps) == 12
    assert all(c.status != "Implemented" for c in gaps)
    assert any(c.control_id == "ADM-12" for c in gaps)


def test_technical_safeguards_cover_required_areas():
    names = {c.name for c in get_controls() if c.family == "Technical"}
    for required in ("Access Control", "Audit Controls", "Integrity Controls",
                     "Person or Entity Authentication", "Transmission Security",
                     "Encryption and Decryption"):
        assert required in names


def test_admin_and_physical_cover_required_areas():
    names = {c.name for c in get_controls()}
    assert "Risk Analysis" in names
    assert "Business Associate Agreements" in names
    assert "Facility Access Controls" in names
    assert "Device and Media Controls" in names


# ---- access reviews ----
def test_seed_reviews_one_per_active_user():
    reviews = seed_access_reviews(USERS)
    active = [u for u in USERS if u.status == "active"]
    assert len(reviews) == len(active) == 24
    assert any(r.status == "pending" for r in reviews)
    assert any(r.status == "attested" for r in reviews)


def test_attest_review_happy_path():
    reviews = seed_access_reviews(USERS)
    pending = next(r for r in reviews if r.status == "pending")
    attest_review(pending, "Nadia Nguyen (IT)")
    assert pending.status == "attested"
    assert pending.reviewed_at


def test_attest_review_rejects_non_pending():
    reviews = seed_access_reviews(USERS)
    attested = next(r for r in reviews if r.status == "attested")
    with pytest.raises(ValueError):
        attest_review(attested, "Nadia Nguyen (IT)")


def test_revoke_review_happy_path():
    reviews = seed_access_reviews(USERS)
    pending = next(r for r in reviews if r.status == "pending")
    revoke_review(pending, "Nadia Nguyen (IT)", "Access not required.")
    assert pending.status == "revoked"


# ---- encryption ----
def test_encryption_inventory_and_gaps():
    items = seed_encryption()
    assert len(items) == 8
    s = encryption_summary(items)
    assert s["total"] == 8
    assert s["gaps"] == 2
    assert "File server — legacy share" in s["at_rest_unencrypted"]


def test_encryption_ehr_database_compliant():
    items = seed_encryption()
    ehr = next(i for i in items if i.system.startswith("EHR database"))
    assert ehr.at_rest == "Encrypted" and ehr.in_transit == "Encrypted"
    assert ehr.status == "Compliant"


# ---- incidents ----
def test_incidents_from_alerts_groups_by_user():
    alerts = run_all_detection(generate_incident_scenario(), USERS)
    incidents = incidents_from_alerts(alerts)
    assert len(incidents) == 5
    names = {i.title.split("— ")[1] for i in incidents}
    assert names == {"Carla Chen", "Kofi Kim", "Mike Ross", "David Diaz",
                     "Marcus Mensah"}
    assert all(i.breach_assessment == "under_review" for i in incidents)


def test_incidents_from_alerts_empty():
    assert incidents_from_alerts([]) == []


def test_incident_severity_from_worst_alert():
    alerts = run_all_detection(generate_incident_scenario(), USERS)
    incidents = incidents_from_alerts(alerts)
    mike = next(i for i in incidents if "Mike Ross" in i.title)
    assert mike.severity == "Critical"


# ---- audit evidence & remediation ----
def test_audit_evidence_one_per_control():
    ev = seed_audit_evidence(get_controls())
    assert len(ev) == 30
    assert len({e.evidence_id for e in ev}) == 30


def test_remediation_recommendations_cover_gaps():
    recs = remediation_recommendations(get_controls())
    assert len(recs) == 12
    assert all(r["recommendation"] for r in recs)
    adm12 = next(r for r in recs if r["control_id"] == "ADM-12")
    assert adm12["priority"] == "High"


# ---- reports ----
def test_build_report_and_markdown():
    events = generate_incident_scenario()
    alerts = run_all_detection(events, USERS)
    controls = get_controls()
    incidents = incidents_from_alerts(alerts)
    report = build_report(events, alerts, controls, incidents, seed_encryption())
    assert report["events"] == 84
    assert report["alerts"]["total"] == 20
    assert report["incidents"]["total"] == 5
    md = to_markdown(report, controls)
    assert "HealthShield" in md and "HIPAA controls" in md
    assert "ADM-12" in md
    parsed = json.loads(to_json(report))
    assert parsed["events"] == 84


# ---- database ----
def test_database_round_trip(tmp_path):
    db_path = tmp_path / "test.db"
    conn = init_db(db_path)
    insert_controls(conn, get_controls())
    assert count(conn, "hipaa_controls") == 30
    kpis = dashboard_kpis(conn)
    assert kpis["controls_total"] == 30
    assert kpis["controls_implemented"] == 18
    conn.close()


# ---- Splunk HEC ----
def test_splunk_default_simulated():
    client = SplunkHECClient()
    assert client.mode == "SIMULATED"
    assert client.get_status()["token_configured"] is False


def test_splunk_test_connection_fails_without_splunk():
    client = SplunkHECClient(token="dummy-token-for-test")
    ok, msg = client.test_connection()
    assert ok is False
    assert client.mode == "SIMULATED"
    assert "Connection failed" in msg


def test_splunk_send_event_noop_when_simulated():
    client = SplunkHECClient()
    assert client.send_event({"event_type": "test"}) is False


# ---- CLI ----
def test_cli_exit_codes():
    import subprocess
    root = Path(__file__).resolve().parent.parent
    # Use the interpreter running pytest (works in a venv, in CI, anywhere).
    venv_py = sys.executable
    r0 = subprocess.run([str(venv_py), "cli.py", "normal_week"],
                        cwd=root, capture_output=True, text=True)
    assert r0.returncode == 0
    assert "Alerts: 0" in r0.stdout
    r1 = subprocess.run([str(venv_py), "cli.py", "incident_scenario"],
                        cwd=root, capture_output=True, text=True)
    assert r1.returncode == 1
    assert "Alerts: 20" in r1.stdout
    r2 = subprocess.run([str(venv_py), "cli.py", "nope"],
                        cwd=root, capture_output=True, text=True)
    assert r2.returncode == 2
