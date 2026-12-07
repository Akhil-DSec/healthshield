"""Generate architecture diagram + charts from real HealthShield runs."""
from __future__ import annotations

import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cli import analyse  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "screenshots"
DOCS = ROOT / "docs"


def architecture():
    fig, ax = plt.subplots(figsize=(11, 6.5))
    ax.set_xlim(0, 11); ax.set_ylim(0, 6.5); ax.axis("off")
    ax.set_title("HealthShield Architecture (synthetic lab)", fontsize=14, weight="bold")
    boxes = [
        (0.3, 4.6, 2.2, 1.2, "Synthetic EHR\nlogs (JSON)", "#dbeafe"),
        (3.2, 4.6, 2.2, 1.2, "Detection engine\n7 rules (HS-01..07)", "#fde68a"),
        (6.1, 4.6, 2.2, 1.2, "SQLite\nhealthshield.db", "#bbf7d0"),
        (9.0, 4.6, 1.7, 1.2, "Splunk HEC\n(SIMULATED)", "#fca5a5"),
        (0.3, 2.4, 2.2, 1.2, "HIPAA controls\n30 (ADM/PHY/TEC)", "#e9d5ff"),
        (3.2, 2.4, 2.2, 1.2, "Access reviews\n+ encryption", "#e9d5ff"),
        (6.1, 2.4, 2.2, 1.2, "Incidents +\nbreach assessment", "#fde68a"),
        (3.2, 0.3, 2.2, 1.2, "Streamlit dashboard", "#dbeafe"),
        (6.1, 0.3, 2.2, 1.2, "FastAPI (read-only)\n/health /alerts /hipaa", "#dbeafe"),
    ]
    for x, y, w, h, text, color in boxes:
        ax.add_patch(plt.Rectangle((x, y), w, h, facecolor=color,
                                   edgecolor="#334155", linewidth=1.2))
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=9)
    for (x1, y1, x2, y2) in [(2.5, 5.2, 3.2, 5.2), (5.4, 5.2, 6.1, 5.2),
                             (8.3, 5.2, 9.0, 5.2), (4.3, 4.6, 4.3, 3.6),
                             (7.2, 4.6, 7.2, 3.6), (4.3, 2.4, 4.3, 1.5),
                             (7.2, 2.4, 7.2, 1.5)]:
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                    arrowprops=dict(arrowstyle="->", color="#334155"))
    ax.text(5.5, 6.2, "All data synthetic — fake patients, fake MRNs. No real PHI.",
            ha="center", fontsize=9, style="italic")
    fig.tight_layout()
    fig.savefig(DOCS / "architecture.png", dpi=150)
    print("wrote", DOCS / "architecture.png")


def charts():
    OUT.mkdir(parents=True, exist_ok=True)
    _, alerts, controls, _, _, report = analyse("incident_scenario")
    # Chart 1: alerts by rule
    from collections import Counter
    by_rule = Counter(a.rule_id for a in alerts)
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.bar(list(by_rule.keys()), list(by_rule.values()), color="#2563eb")
    ax.set_title("Incident scenario — alerts by detection rule")
    ax.set_xlabel("Rule"); ax.set_ylabel("Alert count")
    fig.tight_layout()
    fig.savefig(OUT / "alerts-by-rule.png", dpi=150)
    print("wrote", OUT / "alerts-by-rule.png")
    # Chart 2: HIPAA control status
    h = report["hipaa"]["by_status"]
    fig, ax = plt.subplots(figsize=(7, 4.5))
    ax.bar(list(h.keys()), list(h.values()),
           color=["#16a34a", "#d97706", "#dc2626"])
    ax.set_title("HIPAA Security Rule controls — implementation status (30 total)")
    ax.set_ylabel("Controls")
    fig.tight_layout()
    fig.savefig(OUT / "hipaa-controls-by-status.png", dpi=150)
    print("wrote", OUT / "hipaa-controls-by-status.png")


if __name__ == "__main__":
    architecture()
    charts()
