"""Export the three synthetic datasets as JSON for Splunk ingestion demos."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.ehr import DATASETS  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def main():
    out = ROOT / "data"
    out.mkdir(parents=True, exist_ok=True)
    for name, gen in DATASETS.items():
        events = gen()
        path = out / f"{name}.json"
        with open(path, "w", encoding="utf-8") as fh:
            for e in events:
                fh.write(json.dumps({
                    "event_id": e.event_id, "timestamp": e.timestamp,
                    "user_id": e.user_id, "user_name": e.user_name,
                    "role": e.role, "department": e.department,
                    "patient_mrn": e.patient_mrn, "patient_name": e.patient_name,
                    "patient_department": e.patient_department,
                    "action": e.action, "resource": e.resource,
                    "ip_address": e.ip_address, "device": e.device,
                    "result": e.result, "records_count": e.records_count,
                }) + "\n")
        print(f"{name}: {len(events)} events -> {path}")


if __name__ == "__main__":
    main()
