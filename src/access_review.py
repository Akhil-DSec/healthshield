"""HealthShield — access reviews, encryption assessment, incidents, audit."""
from __future__ import annotations

from datetime import datetime

from .models import (AccessReview, AuditEvidence, EncryptionItem, Incident)

REVIEWERS = ["Nadia Nguyen (IT)", "Marcus Mensah (IT)", "Rosa Rossi (Admin)"]


def seed_access_reviews(users, reviewed_at: str = "2026-12-01T09:00:00") -> list[AccessReview]:
    """One quarterly review per active user; a few pending by design."""
    reviews = []
    for i, u in enumerate(users):
        if u.status != "active":
            continue
        status = "pending" if i % 6 == 0 else "attested"
        reviews.append(AccessReview(
            review_id=f"AR-{i + 1:03d}",
            user_id=u.user_id, user_name=u.name, role=u.role,
            department=u.department,
            access_level="privileged" if u.privileged else "standard",
            reviewer=REVIEWERS[i % len(REVIEWERS)],
            status=status,
            reviewed_at=reviewed_at if status == "attested" else "",
            notes="Access matches role." if status == "attested"
                  else "Awaiting manager attestation.",
        ))
    return reviews


def attest_review(review: AccessReview, reviewer: str, notes: str = "") -> AccessReview:
    if review.status != "pending":
        raise ValueError(f"Review {review.review_id} is {review.status}, not pending")
    review.status = "attested"
    review.reviewer = reviewer
    review.reviewed_at = datetime.now().isoformat(timespec="seconds")
    review.notes = notes or "Attested: access appropriate for role."
    return review


def revoke_review(review: AccessReview, reviewer: str, notes: str = "") -> AccessReview:
    if review.status != "pending":
        raise ValueError(f"Review {review.review_id} is {review.status}, not pending")
    review.status = "revoked"
    review.reviewer = reviewer
    review.reviewed_at = datetime.now().isoformat(timespec="seconds")
    review.notes = notes or "Access revoked: not required for role."
    return review


def seed_encryption() -> list[EncryptionItem]:
    return [
        EncryptionItem("EHR database (PostgreSQL)", "ePHI",
                       "Encrypted", "AES-256 at rest (TDE)",
                       "Encrypted", "TLS 1.2+", "Compliant"),
        EncryptionItem("EHR backups (nightly)", "ePHI",
                       "Encrypted", "AES-256",
                       "Encrypted", "TLS 1.2+", "Compliant"),
        EncryptionItem("File server — legacy share", "ePHI (scanned forms)",
                       "Not Encrypted", "None — legacy share",
                       "Encrypted", "SMB 3.1.1", "Gap"),
        EncryptionItem("Workstation disks", "ePHI (cached)",
                       "Encrypted", "BitLocker",
                       "Encrypted", "TLS 1.2+", "Compliant"),
        EncryptionItem("Email (clinical)", "ePHI (referrals)",
                       "Encrypted", "TLS + encrypted mailbox",
                       "Encrypted", "TLS 1.2+", "Compliant"),
        EncryptionItem("HL7 interface engine", "ePHI (in transit)",
                       "Encrypted", "N/A — transient",
                       "Encrypted", "TLS 1.2+ mutual auth", "Compliant"),
        EncryptionItem("Mobile devices (tablets)", "ePHI (cached)",
                       "Partial", "MDM encryption on 18/22 devices",
                       "Encrypted", "TLS 1.2+", "Gap"),
        EncryptionItem("Imaging archive (PACS)", "PHI (images)",
                       "Encrypted", "AES-256",
                       "Encrypted", "TLS 1.2+", "Compliant"),
    ]


def encryption_summary(items) -> dict:
    return {
        "total": len(items),
        "compliant": sum(1 for i in items if i.status == "Compliant"),
        "gaps": sum(1 for i in items if i.status == "Gap"),
        "at_rest_unencrypted": [i.system for i in items if i.at_rest == "Not Encrypted"],
    }


BREACH_FACTORS = [
    "Nature and extent of the PHI involved",
    "Unauthorised person who used or received the PHI",
    "Whether the PHI was actually acquired or viewed",
    "Extent to which the risk to the PHI has been mitigated",
]


def create_incident(incident_id, title, severity, category, description,
                    alert_ids=None, created_at="2026-12-07T09:00:00") -> Incident:
    return Incident(
        incident_id=incident_id, title=title, severity=severity,
        status="open", category=category, description=description,
        created_at=created_at, alert_ids=alert_ids or [],
        breach_assessment="under_review" if "PHI" in category or "PHI" in title
        else "not_applicable",
    )


def incidents_from_alerts(alerts) -> list[Incident]:
    """Group alerts by user into one incident per affected user."""
    by_user: dict[str, list] = {}
    for a in alerts:
        by_user.setdefault(a.user_name, []).append(a)
    incidents = []
    for i, (user, als) in enumerate(sorted(by_user.items()), start=1):
        sev = "Critical" if any(a.severity == "Critical" for a in als) else \
            "High" if any(a.severity == "High" for a in als) else "Medium"
        incidents.append(create_incident(
            f"INC-{i:03d}",
            f"Unauthorised EHR access pattern — {user}",
            sev, "PHI access",
            f"{len(als)} alert(s) for {user}: "
            + "; ".join(sorted({a.rule_name for a in als})),
            alert_ids=[a.alert_id for a in als],
        ))
    return incidents


def seed_audit_evidence(controls) -> list[AuditEvidence]:
    items = []
    for i, c in enumerate(controls):
        items.append(AuditEvidence(
            evidence_id=f"EVD-{i + 1:03d}",
            control_id=c.control_id,
            title=f"Evidence for {c.control_id} — {c.name}",
            evidence_type="report" if c.status == "Implemented" else "log_export",
            location=c.evidence or "docs/audit/",
            collected_at="2026-12-01T10:00:00",
            notes=c.gap or "Control operating as documented.",
        ))
    return items


def remediation_recommendations(controls) -> list[dict]:
    """One recommendation per control that is not fully Implemented."""
    recs = []
    for c in controls:
        if c.status == "Implemented":
            continue
        recs.append({
            "control_id": c.control_id,
            "family": c.family,
            "requirement": c.requirement,
            "gap": c.gap,
            "recommendation": _recommendation_for(c),
            "priority": "High" if c.status == "Not Implemented" else "Medium",
        })
    return recs


def _recommendation_for(control) -> str:
    hints = {
        "ADM-02": "Fund and assign owners for the 3 high risks; re-score after mitigation.",
        "ADM-03": "Automate deprovisioning from HR termination events; target <4h.",
        "ADM-04": "Tighten role matrix; remove cross-unit record access from 2 roles.",
        "ADM-07": "Re-run DR test after storage upgrade; validate 4h RTO.",
        "ADM-09": "Chase unsigned BAA renewal; suspend data sharing until signed.",
        "ADM-12": "Implement HR-driven automated account disablement on termination.",
        "PHY-03": "Enforce individual logins on shared workstations.",
        "PHY-05": "Schedule certified disposal for the 2 laptops.",
        "TEC-01": "Enforce unit-based access scoping in the EHR; alert on violations.",
        "TEC-05": "Migrate legacy file share to encrypted storage.",
        "TEC-08": "Extend MFA to all clinical staff.",
        "TEC-11": "Complete the 4 pending quarterly access reviews.",
    }
    return hints.get(control.control_id,
                     "Document the gap, assign an owner and a remediation date.")
