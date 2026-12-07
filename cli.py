"""HealthShield CLI — analyse a dataset, print alerts, exit codes.

Exit codes: 0 = no alerts, 1 = alerts found, 2 = error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from src import database as db  # noqa: E402
from src.access_review import seed_access_reviews, seed_audit_evidence, seed_encryption  # noqa: E402
from src.detection import alert_summary, run_all_detection  # noqa: E402
from src.ehr import DATASETS, USERS  # noqa: E402
from src.hipaa import get_controls  # noqa: E402
from src.reports import build_report, to_json, to_markdown  # noqa: E402

ROOT = Path(__file__).resolve().parent


def analyse(dataset: str, db_path: Path | None = None):
    if dataset not in DATASETS:
        raise ValueError(f"Unknown dataset: {dataset} (choose from {sorted(DATASETS)})")
    events = DATASETS[dataset]()
    alerts = run_all_detection(events, USERS)
    controls = get_controls()
    from src.access_review import incidents_from_alerts
    incidents = incidents_from_alerts(alerts)
    encryption = seed_encryption()
    report = build_report(events, alerts, controls, incidents, encryption)
    if db_path:
        conn = db.init_db(db_path)
        db.insert_users(conn, USERS)
        from src.ehr import PATIENTS
        db.insert_patients(conn, PATIENTS)
        db.insert_events(conn, events)
        db.insert_alerts(conn, alerts)
        db.insert_incidents(conn, incidents)
        db.insert_controls(conn, controls)
        db.insert_reviews(conn, seed_access_reviews(USERS))
        db.insert_encryption(conn, encryption)
        db.insert_evidence(conn, seed_audit_evidence(controls))
        conn.close()
    return events, alerts, controls, incidents, encryption, report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="HealthShield CLI")
    parser.add_argument("dataset", choices=sorted(DATASETS))
    parser.add_argument("--format", choices=["console", "json", "markdown"],
                        default="console")
    parser.add_argument("--db", default=None, help="SQLite path to write results to")
    args = parser.parse_args(argv)
    try:
        events, alerts, controls, incidents, encryption, report = analyse(
            args.dataset, Path(args.db) if args.db else None)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(to_json(report))
    elif args.format == "markdown":
        print(to_markdown(report, controls))
    else:
        print(f"Dataset: {args.dataset}")
        print(f"Events analysed: {len(events)}")
        print(f"Alerts: {report['alerts']['total']}")
        print(f"  by severity: {report['alerts']['by_severity']}")
        print(f"  by rule: {report['alerts']['by_rule']}")
        print(f"Incidents: {len(incidents)}")
        h = report["hipaa"]
        print(f"HIPAA controls: {h['by_status']['Implemented']}/{h['total']} "
              f"Implemented, {h['by_status']['Partial']} Partial, "
              f"{h['by_status']['Not Implemented']} Not Implemented")
        print(f"Encryption gaps: {report['encryption_gaps']}")
        for a in alerts:
            print(f"  [{a.severity}] {a.rule_id} {a.rule_name} — "
                  f"{a.user_name} — {a.description}")
    return 1 if alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())
