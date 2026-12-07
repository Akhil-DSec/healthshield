"""HealthShield — reports (console / JSON / Markdown)."""
from __future__ import annotations

import json
from collections import Counter

from .detection import alert_summary
from .hipaa import control_summary, open_gaps


def build_report(events, alerts, controls, incidents, encryption_items) -> dict:
    return {
        "events": len(events),
        "alerts": alert_summary(alerts),
        "hipaa": control_summary(controls),
        "incidents": {
            "total": len(incidents),
            "by_severity": dict(Counter(i.severity for i in incidents)),
            "by_status": dict(Counter(i.status for i in incidents)),
        },
        "encryption_gaps": [i.system for i in encryption_items if i.status == "Gap"],
    }


def to_markdown(report: dict, controls) -> str:
    lines = ["# HealthShield — Security Report", ""]
    lines.append(f"- Events analysed: **{report['events']}**")
    lines.append(f"- Alerts: **{report['alerts']['total']}**")
    lines.append(f"- By severity: {report['alerts']['by_severity']}")
    lines.append(f"- By rule: {report['alerts']['by_rule']}")
    lines.append(f"- Incidents: **{report['incidents']['total']}**")
    h = report["hipaa"]
    lines.append(f"- HIPAA controls: {h['by_status']['Implemented']}/{h['total']} "
                 f"Implemented ({h['implemented_pct']}%), "
                 f"{h['by_status']['Partial']} Partial, "
                 f"{h['by_status']['Not Implemented']} Not Implemented")
    lines.append("")
    lines.append("## Open HIPAA gaps")
    for c in open_gaps(controls):
        lines.append(f"- **{c.control_id}** ({c.family}) — {c.name}: {c.gap}")
    lines.append("")
    lines.append("## Encryption gaps")
    for g in report["encryption_gaps"]:
        lines.append(f"- {g}")
    lines.append("")
    lines.append("> All data is synthetic. This report is a laboratory "
                 "demonstration, not a compliance certification.")
    return "\n".join(lines) + "\n"


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, default=str)
