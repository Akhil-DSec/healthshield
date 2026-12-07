"""Seed the HealthShield SQLite database from a dataset."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cli import analyse  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--dataset", default="incident_scenario")
    p.add_argument("--db", default=str(ROOT / "data" / "healthshield.db"))
    args = p.parse_args()
    events, alerts, controls, incidents, encryption, report = analyse(
        args.dataset, Path(args.db))
    print(f"Seeded {args.db}: {len(events)} events, {len(alerts)} alerts, "
          f"{len(incidents)} incidents, {len(controls)} controls.")
