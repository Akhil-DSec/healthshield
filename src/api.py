"""HealthShield — FastAPI read-only API."""
from __future__ import annotations

import os
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi import FastAPI  # noqa: E402

from src import database as db  # noqa: E402
from src.splunk_hec import SplunkHECClient  # noqa: E402

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "healthshield.db"
app = FastAPI(title="HealthShield API", version="1.0.0")
_hec = SplunkHECClient()


def _conn():
    return db.connect(DB_PATH)


@app.get("/health")
def health():
    return {"status": "ok", "app": "healthshield",
            "splunk": _hec.get_status()["mode"]}


@app.get("/dashboard")
def dashboard():
    conn = _conn()
    try:
        return db.dashboard_kpis(conn)
    finally:
        conn.close()


@app.get("/alerts")
def alerts(severity: str | None = None, limit: int = 50):
    conn = _conn()
    try:
        q = "SELECT * FROM alerts"
        params: list = []
        if severity:
            q += " WHERE severity=?"
            params.append(severity)
        q += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        return [dict(r) for r in conn.execute(q, params)]
    finally:
        conn.close()


@app.get("/incidents")
def incidents():
    conn = _conn()
    try:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM incidents ORDER BY created_at DESC")]
    finally:
        conn.close()


@app.get("/hipaa")
def hipaa(family: str | None = None):
    conn = _conn()
    try:
        q = "SELECT * FROM hipaa_controls"
        params: list = []
        if family:
            q += " WHERE family=?"
            params.append(family)
        return [dict(r) for r in conn.execute(q, params)]
    finally:
        conn.close()


@app.get("/splunk")
def splunk_status():
    return _hec.get_status()
