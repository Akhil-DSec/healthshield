"""HealthShield — detection rules for EHR access monitoring.

Rule thresholds are documented constants. Each rule returns Alert objects.
MITRE ATT&CK mappings are for the relevant technique family where one
applies; healthcare access abuse is primarily an insider / valid-account
problem (T1078 Valid Accounts, T1005 Data from Local System, T1041
Exfiltration Over C2 Channel for bulk export).
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta

from .models import Alert, EHREvent

BULK_DISTINCT_PATIENTS = 10      # distinct patients in 60 min
BULK_WINDOW_MIN = 60
BULK_EXPORT_RECORDS = 50         # records in a single export
FAILED_LOGIN_BURST = 5           # failures in 10 min
FAILED_WINDOW_MIN = 10
AFTER_HOURS_START = 22
AFTER_HOURS_END = 5

RULES = {
    "HS-01": ("Out-of-Unit Record Access", "High", "T1078"),
    "HS-02": ("Bulk Record Access", "High", "T1005"),
    "HS-03": ("After-Hours Access", "Medium", "T1078"),
    "HS-04": ("Terminated Employee Access", "Critical", "T1078"),
    "HS-05": ("Privileged Account Anomaly", "Critical", "T1078"),
    "HS-06": ("Failed Login Burst", "High", "T1110.001"),
    "HS-07": ("Bulk PHI Export", "Critical", "T1041"),
}


def _alert(rule_id, ev, description, patient_mrn=""):
    name, severity, mitre = RULES[rule_id]
    return Alert(
        alert_id=f"AL-{rule_id}-{ev.event_id}",
        rule_id=rule_id, rule_name=name, severity=severity,
        user_id=ev.user_id, user_name=ev.user_name,
        patient_mrn=patient_mrn or ev.patient_mrn,
        description=description, timestamp=ev.timestamp,
        mitre_technique=mitre,
    )


def detect_out_of_unit(events: list[EHREvent]) -> list[Alert]:
    """Clinical staff viewing a patient from a different treating unit.

    Billing/admin/IT roles are excluded: their work legitimately spans units.
    Pharmacists are also excluded: medication review legitimately spans units.
    """
    alerts, seen = [], set()
    clinical = {"physician", "nurse"}
    for ev in events:
        if ev.role not in clinical or ev.action not in ("view", "modify", "export"):
            continue
        if not ev.patient_department or ev.department == ev.patient_department:
            continue
        key = (ev.user_id, ev.patient_mrn)
        if key in seen:
            continue
        seen.add(key)
        alerts.append(_alert(
            "HS-01", ev,
            f"{ev.user_name} ({ev.role}, {ev.department}) accessed record "
            f"{ev.patient_mrn} belonging to {ev.patient_department} "
            f"(outside care unit).",
            ev.patient_mrn))
    return alerts


def detect_bulk_access(events: list[EHREvent]) -> list[Alert]:
    """>10 distinct patients viewed by one user in a 60-minute window."""
    by_user: dict[str, list[EHREvent]] = defaultdict(list)
    for ev in events:
        if ev.action in ("view", "modify") and ev.patient_mrn:
            by_user[ev.user_id].append(ev)
    alerts = []
    for user_id, evs in by_user.items():
        evs.sort(key=lambda e: e.timestamp)
        for i, ev in enumerate(evs):
            start = ev.ts()
            window = [e for e in evs[i:]
                      if e.ts() <= start + timedelta(minutes=BULK_WINDOW_MIN)]
            distinct = {e.patient_mrn for e in window}
            if len(distinct) > BULK_DISTINCT_PATIENTS:
                alerts.append(_alert(
                    "HS-02", ev,
                    f"{ev.user_name} accessed {len(distinct)} distinct patient "
                    f"records within {BULK_WINDOW_MIN} minutes "
                    f"(threshold {BULK_DISTINCT_PATIENTS})."))
                break
    return alerts


def detect_after_hours(events: list[EHREvent], on_call: set[str]) -> list[Alert]:
    """Access 22:00-05:00 by staff who are not on call."""
    alerts, seen = [], set()
    for ev in events:
        if ev.action not in ("view", "modify", "export", "admin_action"):
            continue
        hour = ev.ts().hour
        if not (hour >= AFTER_HOURS_START or hour < AFTER_HOURS_END):
            continue
        if ev.user_id in on_call:
            continue
        if ev.user_id in seen:
            continue
        seen.add(ev.user_id)
        alerts.append(_alert(
            "HS-03", ev,
            f"{ev.user_name} accessed EHR at {ev.timestamp} (after hours, "
            f"not on call)."))
    return alerts


def detect_terminated(events: list[EHREvent], terminated: set[str]) -> list[Alert]:
    alerts = []
    for ev in events:
        if ev.user_id in terminated and ev.result == "success":
            alerts.append(_alert(
                "HS-04", ev,
                f"Terminated employee {ev.user_name} successfully "
                f"{ev.action} at {ev.timestamp}. Account should be disabled."))
    return alerts


def detect_privileged_anomaly(events: list[EHREvent], privileged: set[str]) -> list[Alert]:
    """Privileged account doing bulk exports or after-hours admin work."""
    alerts = []
    for ev in events:
        if ev.user_id not in privileged:
            continue
        if ev.action == "export" and ev.records_count >= BULK_EXPORT_RECORDS:
            alerts.append(_alert(
                "HS-05", ev,
                f"Privileged account {ev.user_name} exported "
                f"{ev.records_count} records (threshold {BULK_EXPORT_RECORDS})."))
        elif ev.action == "admin_action":
            hour = ev.ts().hour
            if hour >= AFTER_HOURS_START or hour < AFTER_HOURS_END:
                alerts.append(_alert(
                    "HS-05", ev,
                    f"Privileged account {ev.user_name} performed admin action "
                    f"after hours at {ev.timestamp}."))
    return alerts


def detect_failed_login_burst(events: list[EHREvent]) -> list[Alert]:
    by_user: dict[str, list[EHREvent]] = defaultdict(list)
    for ev in events:
        if ev.action == "login_failed" and ev.result == "failure":
            by_user[ev.user_id].append(ev)
    alerts = []
    for user_id, evs in by_user.items():
        evs.sort(key=lambda e: e.timestamp)
        for i, ev in enumerate(evs):
            start = ev.ts()
            window = [e for e in evs[i:]
                      if e.ts() <= start + timedelta(minutes=FAILED_WINDOW_MIN)]
            if len(window) >= FAILED_LOGIN_BURST:
                alerts.append(_alert(
                    "HS-06", ev,
                    f"{len(window)} failed logins for {ev.user_name} within "
                    f"{FAILED_WINDOW_MIN} minutes (threshold {FAILED_LOGIN_BURST})."))
                break
    return alerts


def detect_bulk_export(events: list[EHREvent]) -> list[Alert]:
    alerts = []
    for ev in events:
        if ev.action == "export" and ev.records_count >= BULK_EXPORT_RECORDS:
            alerts.append(_alert(
                "HS-07", ev,
                f"{ev.user_name} exported {ev.records_count} patient records "
                f"in a single export (threshold {BULK_EXPORT_RECORDS})."))
    return alerts


def run_all_detection(events: list[EHREvent], users) -> list[Alert]:
    """Run every rule. `users` is the USERS list from src.ehr."""
    on_call = {u.user_id for u in users if u.on_call}
    terminated = {u.user_id for u in users if u.status == "terminated"}
    privileged = {u.user_id for u in users if u.privileged}
    alerts = []
    alerts += detect_out_of_unit(events)
    alerts += detect_bulk_access(events)
    alerts += detect_after_hours(events, on_call)
    alerts += detect_terminated(events, terminated)
    alerts += detect_privileged_anomaly(events, privileged)
    alerts += detect_failed_login_burst(events)
    alerts += detect_bulk_export(events)
    # de-duplicate identical (rule, user, event) alerts
    seen, unique = set(), []
    for a in alerts:
        if a.alert_id not in seen:
            seen.add(a.alert_id)
            unique.append(a)
    unique.sort(key=lambda a: a.timestamp)
    return unique


def alert_summary(alerts: list[Alert]) -> dict:
    return {
        "total": len(alerts),
        "by_severity": dict(Counter(a.severity for a in alerts)),
        "by_rule": dict(Counter(a.rule_id for a in alerts)),
        "by_user": dict(Counter(a.user_name for a in alerts)),
    }
