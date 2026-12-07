"""HealthShield — synthetic EHR access log generator.

Deterministic (seed 42). All names, MRNs, IPs are invented.
No real patient data. Used to produce three datasets:
normal_week, incident_scenario, mixed_week.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta

from .models import EHREvent, Patient, User

DEPARTMENTS = ["ER", "Cardiology", "Oncology", "Pediatrics", "Radiology"]

FIRST = ["Amara", "Ben", "Carla", "David", "Elena", "Farah", "George",
         "Hana", "Ivan", "Julia", "Kofi", "Lena", "Marcus", "Nadia",
         "Omar", "Priya", "Quinn", "Rosa", "Samuel", "Tara", "Umar",
         "Vera", "Walter", "Xena", "Yusuf", "Zoe"]
LAST = ["Adeyemi", "Baker", "Chen", "Diaz", "Ellis", "Farouk", "Garcia",
        "Haddad", "Iversen", "Jensen", "Kim", "Lopez", "Mensah", "Nguyen",
        "Okafor", "Patel", "Quintero", "Rossi", "Singh", "Tanaka",
        "Umar", "Vargas", "Wright", "Xu", "Yamada", "Zhao"]

USERS = [
    User("u001", "Amara Adeyemi", "physician", "Cardiology", on_call=True),
    User("u002", "Ben Baker", "physician", "Oncology"),
    User("u003", "Carla Chen", "nurse", "Cardiology"),
    User("u004", "David Diaz", "nurse", "Oncology"),
    User("u005", "Elena Ellis", "nurse", "ER"),
    User("u006", "Farah Farouk", "physician", "ER", on_call=True),
    User("u007", "George Garcia", "physician", "Pediatrics"),
    User("u008", "Hana Haddad", "nurse", "Pediatrics"),
    User("u009", "Ivan Iversen", "physician", "Radiology"),
    User("u010", "Julia Jensen", "nurse", "Radiology"),
    User("u011", "Kofi Kim", "billing", "Billing"),
    User("u012", "Lena Lopez", "billing", "Billing"),
    User("u013", "Marcus Mensah", "it_admin", "IT", privileged=True),
    User("u014", "Nadia Nguyen", "it_admin", "IT", privileged=True),
    User("u015", "Omar Okafor", "pharmacist", "Pharmacy"),
    User("u016", "Priya Patel", "physician", "Cardiology"),
    User("u017", "Quinn Quintero", "nurse", "ER", on_call=True),
    User("u018", "Rosa Rossi", "admin", "Billing"),
    User("u019", "Samuel Singh", "physician", "Oncology", on_call=True),
    User("u020", "Tara Tanaka", "nurse", "Oncology"),
    User("u021", "Mike Ross", "nurse", "Cardiology", status="terminated"),
    User("u022", "Vera Vargas", "physician", "Pediatrics"),
    User("u023", "Walter Wright", "admin", "IT", privileged=True),
    User("u024", "Xena Xu", "nurse", "ER"),
    User("u025", "Yusuf Yamada", "physician", "ER"),
]

PATIENTS: list[Patient] = []
_rng = random.Random(42)
for i, dept in enumerate(DEPARTMENTS):
    for j in range(12):
        idx = i * 12 + j
        PATIENTS.append(Patient(
            mrn=f"MRN-{100001 + idx}",
            name=f"{FIRST[idx % len(FIRST)]} {LAST[(idx * 7) % len(LAST)]}",
            department=dept,
            dob_year=1945 + (idx * 3) % 75,
        ))

IP_PREFIXES = ["10.20.1.", "10.20.2.", "10.20.3.", "10.20.4."]
DEVICES = ["WS-ER-01", "WS-CARD-02", "WS-ONC-03", "WS-PED-04", "WS-RAD-05",
           "WS-BILL-06", "WS-IT-07", "LAPTOP-11", "LAPTOP-12", "TABLET-21"]

BASE = datetime(2026, 11, 30, 7, 0, 0)  # Monday


def _event(rng, eid, ts, user, patient, action, resource, result="success",
           records=1, ip=None):
    return EHREvent(
        event_id=eid,
        timestamp=ts.isoformat(),
        user_id=user.user_id,
        user_name=user.name,
        role=user.role,
        department=user.department,
        patient_mrn=patient.mrn if patient else "",
        patient_name=patient.name if patient else "",
        patient_department=patient.department if patient else "",
        action=action,
        resource=resource,
        ip_address=ip or f"{rng.choice(IP_PREFIXES)}{rng.randint(10, 250)}",
        device=rng.choice(DEVICES),
        result=result,
        records_count=records,
    )


def _patients_in(dept):
    return [p for p in PATIENTS if p.department == dept]


def _normal_day(rng, day_offset, start_n):
    """One normal business day: ~60 events, in-unit access only."""
    events, n = [], start_n
    for hour in range(7, 19):
        for _ in range(rng.randint(3, 6)):
            user = rng.choice([u for u in USERS if u.status == "active"])
            # clinical staff see their own unit's patients; billing/IT see none
            if user.role in ("billing", "admin"):
                patient = rng.choice(PATIENTS)
                action = rng.choice(["view", "view", "print"])
            elif user.role == "it_admin":
                patient = rng.choice(PATIENTS)
                action = rng.choice(["view", "admin_action"])
            else:
                dept = user.department if user.department in DEPARTMENTS \
                    else rng.choice(DEPARTMENTS)
                patient = rng.choice(_patients_in(dept))
                action = rng.choice(["login", "view", "view", "view", "modify"])
            ts = BASE + timedelta(days=day_offset, hours=hour - 7,
                                  minutes=rng.randint(0, 59))
            n += 1
            events.append(_event(rng, f"EV-{n:05d}", ts, user, patient, action,
                                 f"EHR/{patient.mrn}" if patient else "EHR/admin"))
    # a couple of isolated failed logins (below burst threshold)
    for _ in range(2):
        user = rng.choice(USERS[:10])
        ts = BASE + timedelta(days=day_offset, hours=rng.randint(8, 16),
                              minutes=rng.randint(0, 59))
        n += 1
        events.append(_event(rng, f"EV-{n:05d}", ts, user, None, "login_failed",
                             "EHR/login", result="failure", records=0))
    # one on-call after-hours access (allowed)
    user = rng.choice([u for u in USERS if u.on_call])
    patient = rng.choice(_patients_in(user.department))
    ts = BASE + timedelta(days=day_offset, hours=23, minutes=rng.randint(0, 59))
    n += 1
    events.append(_event(rng, f"EV-{n:05d}", ts, user, patient, "view",
                         f"EHR/{patient.mrn}"))
    events.sort(key=lambda e: e.timestamp)
    return events, n


def generate_normal_week():
    rng = random.Random(42)
    events, n = [], 0
    for d in range(7):
        day, n = _normal_day(rng, d, n)
        events.extend(day)
    return events


def generate_incident_scenario():
    """Deterministic attack scenario (~120 events) with injected abuse."""
    rng = random.Random(42)
    events, n = [], 0
    # background normal traffic for one day
    day, n = _normal_day(rng, 0, n)
    events.extend(day)

    snooper = next(u for u in USERS if u.user_id == "u003")  # Carla Chen, Cardiology nurse
    onc = _patients_in("Oncology")
    ts0 = BASE + timedelta(hours=10)
    # 1. Out-of-unit snooping: 14 Oncology records in 56 minutes
    for i in range(14):
        n += 1
        events.append(_event(rng, f"EV-{n:05d}", ts0 + timedelta(minutes=i * 4),
                             snooper, onc[i % len(onc)], "view",
                             f"EHR/{onc[i % len(onc)].mrn}"))
    # 2. Bulk PHI export by billing user (87 records)
    billing = next(u for u in USERS if u.user_id == "u011")
    n += 1
    events.append(_event(rng, f"EV-{n:05d}", BASE + timedelta(hours=11, minutes=30),
                         billing, None, "export", "EHR/bulk-export",
                         records=87, ip="10.20.2.44"))
    # 3. Terminated employee logs in successfully
    terminated = next(u for u in USERS if u.user_id == "u021")
    pat = rng.choice(_patients_in("Cardiology"))
    n += 1
    events.append(_event(rng, f"EV-{n:05d}", BASE + timedelta(hours=13, minutes=5),
                         terminated, pat, "login", "EHR/login"))
    n += 1
    events.append(_event(rng, f"EV-{n:05d}", BASE + timedelta(hours=13, minutes=7),
                         terminated, pat, "view", f"EHR/{pat.mrn}"))
    # 4. Privileged admin bulk export after hours (02:15)
    admin = next(u for u in USERS if u.user_id == "u013")
    n += 1
    events.append(_event(rng, f"EV-{n:05d}", BASE + timedelta(days=1, hours=-4, minutes=45),
                         admin, None, "export", "EHR/admin-export",
                         records=120, ip="10.20.3.99"))
    # 5. Failed-login burst: 6 failures for Jane-like target (use u004) in 8 minutes
    target = next(u for u in USERS if u.user_id == "u004")
    for i in range(6):
        n += 1
        events.append(_event(rng, f"EV-{n:05d}",
                             BASE + timedelta(hours=15, minutes=i),
                             target, None, "login_failed", "EHR/login",
                             result="failure", records=0, ip="203.0.113.77"))
    events.sort(key=lambda e: e.timestamp)
    return events


def generate_mixed_week():
    """Normal week + a subset of the incident events (snooping + export)."""
    events = generate_normal_week()
    rng = random.Random(42)
    snooper = next(u for u in USERS if u.user_id == "u003")
    onc = _patients_in("Oncology")
    ts0 = BASE + timedelta(days=3, hours=10)
    n = len(events)
    for i in range(12):
        n += 1
        events.append(_event(rng, f"EV-{n:05d}", ts0 + timedelta(minutes=i * 4),
                             snooper, onc[i % len(onc)], "view",
                             f"EHR/{onc[i % len(onc)].mrn}"))
    billing = next(u for u in USERS if u.user_id == "u011")
    n += 1
    events.append(_event(rng, f"EV-{n:05d}", BASE + timedelta(days=3, hours=11, minutes=30),
                         billing, None, "export", "EHR/bulk-export",
                         records=64, ip="10.20.2.44"))
    events.sort(key=lambda e: e.timestamp)
    return events


DATASETS = {
    "normal_week": generate_normal_week,
    "incident_scenario": generate_incident_scenario,
    "mixed_week": generate_mixed_week,
}
