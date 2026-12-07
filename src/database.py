"""HealthShield — SQLite database layer."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY, name TEXT, role TEXT, department TEXT,
    privileged INTEGER, on_call INTEGER, status TEXT
);
CREATE TABLE IF NOT EXISTS patients (
    mrn TEXT PRIMARY KEY, name TEXT, department TEXT, dob_year INTEGER
);
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY, timestamp TEXT, user_id TEXT, user_name TEXT,
    role TEXT, department TEXT, patient_mrn TEXT, patient_name TEXT,
    patient_department TEXT, action TEXT, resource TEXT, ip_address TEXT,
    device TEXT, result TEXT, records_count INTEGER
);
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY, rule_id TEXT, rule_name TEXT, severity TEXT,
    user_id TEXT, user_name TEXT, patient_mrn TEXT, description TEXT,
    timestamp TEXT, status TEXT, mitre_technique TEXT
);
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY, title TEXT, severity TEXT, status TEXT,
    category TEXT, description TEXT, created_at TEXT, alert_ids TEXT,
    breach_assessment TEXT
);
CREATE TABLE IF NOT EXISTS hipaa_controls (
    control_id TEXT PRIMARY KEY, family TEXT, requirement TEXT, name TEXT,
    description TEXT, status TEXT, evidence TEXT, gap TEXT
);
CREATE TABLE IF NOT EXISTS access_reviews (
    review_id TEXT PRIMARY KEY, user_id TEXT, user_name TEXT, role TEXT,
    department TEXT, access_level TEXT, reviewer TEXT, status TEXT,
    reviewed_at TEXT, notes TEXT
);
CREATE TABLE IF NOT EXISTS encryption (
    system TEXT PRIMARY KEY, data_type TEXT, at_rest TEXT, at_rest_method TEXT,
    in_transit TEXT, in_transit_method TEXT, status TEXT
);
CREATE TABLE IF NOT EXISTS audit_evidence (
    evidence_id TEXT PRIMARY KEY, control_id TEXT, title TEXT,
    evidence_type TEXT, location TEXT, collected_at TEXT, notes TEXT
);
"""


def connect(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str | Path) -> sqlite3.Connection:
    conn = connect(db_path)
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def insert_users(conn, users) -> None:
    conn.executemany(
        "INSERT OR REPLACE INTO users VALUES (?,?,?,?,?,?,?)",
        [(u.user_id, u.name, u.role, u.department, int(u.privileged),
          int(u.on_call), u.status) for u in users],
    )
    conn.commit()


def insert_patients(conn, patients) -> None:
    conn.executemany(
        "INSERT OR REPLACE INTO patients VALUES (?,?,?,?)",
        [(p.mrn, p.name, p.department, p.dob_year) for p in patients],
    )
    conn.commit()


def insert_events(conn, events) -> None:
    conn.executemany(
        "INSERT OR REPLACE INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [(e.event_id, e.timestamp, e.user_id, e.user_name, e.role,
          e.department, e.patient_mrn, e.patient_name, e.patient_department,
          e.action, e.resource, e.ip_address, e.device, e.result,
          e.records_count) for e in events],
    )
    conn.commit()


def insert_alerts(conn, alerts) -> None:
    conn.executemany(
        "INSERT OR REPLACE INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        [(a.alert_id, a.rule_id, a.rule_name, a.severity, a.user_id,
          a.user_name, a.patient_mrn, a.description, a.timestamp, a.status,
          a.mitre_technique) for a in alerts],
    )
    conn.commit()


def insert_incidents(conn, incidents) -> None:
    conn.executemany(
        "INSERT OR REPLACE INTO incidents VALUES (?,?,?,?,?,?,?,?,?)",
        [(i.incident_id, i.title, i.severity, i.status, i.category,
          i.description, i.created_at, json.dumps(i.alert_ids),
          i.breach_assessment) for i in incidents],
    )
    conn.commit()


def insert_controls(conn, controls) -> None:
    conn.executemany(
        "INSERT OR REPLACE INTO hipaa_controls VALUES (?,?,?,?,?,?,?,?)",
        [(c.control_id, c.family, c.requirement, c.name, c.description,
          c.status, c.evidence, c.gap) for c in controls],
    )
    conn.commit()


def insert_reviews(conn, reviews) -> None:
    conn.executemany(
        "INSERT OR REPLACE INTO access_reviews VALUES (?,?,?,?,?,?,?,?,?,?)",
        [(r.review_id, r.user_id, r.user_name, r.role, r.department,
          r.access_level, r.reviewer, r.status, r.reviewed_at, r.notes)
         for r in reviews],
    )
    conn.commit()


def insert_encryption(conn, items) -> None:
    conn.executemany(
        "INSERT OR REPLACE INTO encryption VALUES (?,?,?,?,?,?,?)",
        [(i.system, i.data_type, i.at_rest, i.at_rest_method, i.in_transit,
          i.in_transit_method, i.status) for i in items],
    )
    conn.commit()


def insert_evidence(conn, items) -> None:
    conn.executemany(
        "INSERT OR REPLACE INTO audit_evidence VALUES (?,?,?,?,?,?,?)",
        [(e.evidence_id, e.control_id, e.title, e.evidence_type, e.location,
          e.collected_at, e.notes) for e in items],
    )
    conn.commit()


def count(conn, table: str, where: str = "") -> int:
    q = f"SELECT COUNT(*) AS n FROM {table} {where}"
    return conn.execute(q).fetchone()["n"]


def dashboard_kpis(conn) -> dict:
    return {
        "events": count(conn, "events"),
        "alerts": count(conn, "alerts"),
        "open_alerts": count(conn, "alerts", "WHERE status='open'"),
        "critical_alerts": count(conn, "alerts", "WHERE severity='Critical'"),
        "incidents": count(conn, "incidents"),
        "open_incidents": count(conn, "incidents", "WHERE status IN ('open','investigating')"),
        "controls_implemented": count(conn, "hipaa_controls", "WHERE status='Implemented'"),
        "controls_total": count(conn, "hipaa_controls"),
        "controls_partial": count(conn, "hipaa_controls", "WHERE status='Partial'"),
        "controls_missing": count(conn, "hipaa_controls", "WHERE status='Not Implemented'"),
        "reviews_pending": count(conn, "access_reviews", "WHERE status='pending'"),
        "encryption_gaps": count(conn, "encryption", "WHERE status='Gap'"),
    }
