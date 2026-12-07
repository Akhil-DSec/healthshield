"""Tests: EHR generator and detection rules."""
from __future__ import annotations

import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.detection import (  # noqa: E402
    BULK_DISTINCT_PATIENTS, BULK_EXPORT_RECORDS, FAILED_LOGIN_BURST,
    detect_after_hours, detect_bulk_access, detect_bulk_export,
    detect_failed_login_burst, detect_out_of_unit, detect_privileged_anomaly,
    detect_terminated, run_all_detection)
from src.ehr import (  # noqa: E402
    DATASETS, PATIENTS, USERS, generate_incident_scenario,
    generate_mixed_week, generate_normal_week)
from src.models import EHREvent  # noqa: E402


def _ev(user, patient, action, ts, result="success", records=1):
    return EHREvent(
        event_id=f"T-{ts.strftime('%H%M%S')}-{action}",
        timestamp=ts.isoformat(), user_id=user.user_id, user_name=user.name,
        role=user.role, department=user.department,
        patient_mrn=patient.mrn if patient else "",
        patient_name=patient.name if patient else "",
        patient_department=patient.department if patient else "",
        action=action, resource="EHR/test", ip_address="10.20.1.10",
        device="WS-TEST-01", result=result, records_count=records)


def _user(uid):
    return next(u for u in USERS if u.user_id == uid)


def _patient(dept, idx=0):
    return [p for p in PATIENTS if p.department == dept][idx]


BASE = datetime(2026, 11, 30, 10, 0, 0)


# ---- generator ----
def test_users_and_patients_counts():
    assert len(USERS) == 25
    assert len(PATIENTS) == 60
    assert len({u.user_id for u in USERS}) == 25
    assert len({p.mrn for p in PATIENTS}) == 60


def test_all_mrns_fake_format():
    assert all(p.mrn.startswith("MRN-1") for p in PATIENTS)


def test_normal_week_event_count_and_determinism():
    evs = generate_normal_week()
    assert len(evs) == 409
    assert generate_normal_week() == evs  # deterministic


def test_incident_scenario_event_count():
    assert len(generate_incident_scenario()) == 84


def test_mixed_week_event_count():
    assert len(generate_mixed_week()) == 422


def test_datasets_registered():
    assert set(DATASETS) == {"normal_week", "incident_scenario", "mixed_week"}


# ---- HS-01 out-of-unit ----
def test_out_of_unit_triggers():
    nurse = _user("u003")  # Cardiology nurse
    ev = _ev(nurse, _patient("Oncology"), "view", BASE)
    alerts = detect_out_of_unit([ev])
    assert len(alerts) == 1 and alerts[0].rule_id == "HS-01"
    assert alerts[0].severity == "High"


def test_out_of_unit_no_trigger_same_unit():
    nurse = _user("u003")
    ev = _ev(nurse, _patient("Cardiology"), "view", BASE)
    assert detect_out_of_unit([ev]) == []


def test_out_of_unit_no_trigger_billing():
    billing = _user("u011")
    ev = _ev(billing, _patient("Oncology"), "view", BASE)
    assert detect_out_of_unit([ev]) == []


def test_out_of_unit_no_trigger_pharmacist():
    pharm = _user("u015")
    ev = _ev(pharm, _patient("Oncology"), "view", BASE)
    assert detect_out_of_unit([ev]) == []


def test_out_of_unit_dedupes_same_patient():
    nurse = _user("u003")
    pat = _patient("Oncology")
    evs = [_ev(nurse, pat, "view", BASE + timedelta(minutes=i)) for i in range(3)]
    assert len(detect_out_of_unit(evs)) == 1


# ---- HS-02 bulk access ----
def test_bulk_access_triggers():
    nurse = _user("u003")
    evs = [_ev(nurse, _patient("Cardiology", i % 12), "view",
               BASE + timedelta(minutes=i * 4)) for i in range(11)]
    alerts = detect_bulk_access(evs)
    assert len(alerts) == 1 and alerts[0].rule_id == "HS-02"


def test_bulk_access_boundary_no_trigger():
    nurse = _user("u003")
    evs = [_ev(nurse, _patient("Cardiology", i % 12), "view",
               BASE + timedelta(minutes=i * 4))
           for i in range(BULK_DISTINCT_PATIENTS)]
    assert detect_bulk_access(evs) == []


def test_bulk_access_no_trigger_spread_over_time():
    nurse = _user("u003")
    evs = [_ev(nurse, _patient("Cardiology", i % 12), "view",
               BASE + timedelta(hours=i * 2)) for i in range(11)]
    assert detect_bulk_access(evs) == []


# ---- HS-03 after hours ----
def test_after_hours_triggers():
    nurse = _user("u003")  # not on call
    ev = _ev(nurse, _patient("Cardiology"), "view",
            datetime(2026, 11, 30, 23, 30))
    assert len(detect_after_hours([ev], on_call=set())) == 1


def test_after_hours_no_trigger_on_call():
    doc = _user("u001")  # on call
    ev = _ev(doc, _patient("Cardiology"), "view",
            datetime(2026, 11, 30, 23, 30))
    assert detect_after_hours([ev], on_call={"u001"}) == []


def test_after_hours_no_trigger_business_hours():
    nurse = _user("u003")
    ev = _ev(nurse, _patient("Cardiology"), "view", BASE)
    assert detect_after_hours([ev], on_call=set()) == []


# ---- HS-04 terminated ----
def test_terminated_triggers():
    term = _user("u021")
    ev = _ev(term, _patient("Cardiology"), "login", BASE)
    alerts = detect_terminated([ev], terminated={"u021"})
    assert len(alerts) == 1 and alerts[0].severity == "Critical"


def test_terminated_no_trigger_failed_login():
    term = _user("u021")
    ev = _ev(term, None, "login_failed", BASE, result="failure", records=0)
    assert detect_terminated([ev], terminated={"u021"}) == []


# ---- HS-05 privileged ----
def test_privileged_bulk_export_triggers():
    admin = _user("u013")
    ev = _ev(admin, None, "export", BASE, records=120)
    alerts = detect_privileged_anomaly([ev], privileged={"u013"})
    assert len(alerts) == 1 and alerts[0].rule_id == "HS-05"


def test_privileged_small_export_no_trigger():
    admin = _user("u013")
    ev = _ev(admin, None, "export", BASE, records=10)
    assert detect_privileged_anomaly([ev], privileged={"u013"}) == []


def test_privileged_non_admin_no_trigger():
    nurse = _user("u003")
    ev = _ev(nurse, None, "export", BASE, records=120)
    assert detect_privileged_anomaly([ev], privileged={"u013"}) == []


# ---- HS-06 failed login burst ----
def test_failed_login_burst_triggers():
    user = _user("u004")
    evs = [_ev(user, None, "login_failed", BASE + timedelta(minutes=i),
               result="failure", records=0) for i in range(FAILED_LOGIN_BURST)]
    alerts = detect_failed_login_burst(evs)
    assert len(alerts) == 1 and alerts[0].rule_id == "HS-06"


def test_failed_login_burst_below_threshold():
    user = _user("u004")
    evs = [_ev(user, None, "login_failed", BASE + timedelta(minutes=i),
               result="failure", records=0)
           for i in range(FAILED_LOGIN_BURST - 1)]
    assert detect_failed_login_burst(evs) == []


# ---- HS-07 bulk export ----
def test_bulk_export_triggers():
    user = _user("u011")
    ev = _ev(user, None, "export", BASE, records=BULK_EXPORT_RECORDS)
    alerts = detect_bulk_export([ev])
    assert len(alerts) == 1 and alerts[0].severity == "Critical"


def test_bulk_export_below_threshold():
    user = _user("u011")
    ev = _ev(user, None, "export", BASE, records=BULK_EXPORT_RECORDS - 1)
    assert detect_bulk_export([ev]) == []


# ---- end-to-end ----
def test_run_all_normal_week_zero_alerts():
    assert run_all_detection(generate_normal_week(), USERS) == []


def test_run_all_incident_scenario_counts():
    alerts = run_all_detection(generate_incident_scenario(), USERS)
    assert len(alerts) == 20
    from collections import Counter
    by_rule = Counter(a.rule_id for a in alerts)
    assert by_rule == {"HS-01": 12, "HS-02": 1, "HS-07": 2, "HS-04": 2,
                       "HS-06": 1, "HS-03": 1, "HS-05": 1}


def test_run_all_mixed_week_counts():
    alerts = run_all_detection(generate_mixed_week(), USERS)
    assert len(alerts) == 14
    from collections import Counter
    assert Counter(a.rule_id for a in alerts) == {"HS-01": 12, "HS-02": 1,
                                                  "HS-07": 1}


def test_alerts_have_mitre_mapping():
    alerts = run_all_detection(generate_incident_scenario(), USERS)
    assert all(a.mitre_technique for a in alerts)
    assert all(a.severity in ("Critical", "High", "Medium", "Low") for a in alerts)
