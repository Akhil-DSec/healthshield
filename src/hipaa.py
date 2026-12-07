"""HealthShield — HIPAA Security Rule control mapping.

Control names follow the HIPAA Security Rule (45 CFR Part 164, Subpart C).
This is a learning/demonstration mapping of the synthetic lab environment.
It is NOT a compliance certification, audit result, or legal advice.
Statuses describe the fictional "Meridian Community Health" lab only.
"""
from __future__ import annotations

from .models import HIPAAControl

# (control_id, family, requirement, name, description, status, evidence, gap)
_CONTROL_ROWS = [
    # ---- Administrative safeguards (12) ----
    ("ADM-01", "Administrative", "164.308(a)(1)", "Risk Analysis",
     "Conduct an accurate and thorough assessment of risks to ePHI.",
     "Implemented", "docs/audit/risk-analysis-2026.pdf",
     "Annual review due Q1 2027."),
    ("ADM-02", "Administrative", "164.308(a)(2)", "Risk Management",
     "Implement measures sufficient to reduce risks to a reasonable level.",
     "Partial", "docs/audit/risk-register.csv",
     "3 high risks lack a funded remediation plan."),
    ("ADM-03", "Administrative", "164.308(a)(3)", "Workforce Security",
     "Authorise, establish and terminate workforce access to ePHI.",
     "Partial", "docs/audit/access-termination-log.csv",
     "Terminated-employee deprovisioning took >24h in 1 case (see INC-002)."),
    ("ADM-04", "Administrative", "164.308(a)(4)", "Information Access Management",
     "Grant access to ePHI only as necessary for the workforce member's role.",
     "Partial", "docs/audit/role-access-matrix.csv",
     "2 roles hold broader record access than their duties require."),
    ("ADM-05", "Administrative", "164.308(a)(5)", "Security Awareness and Training",
     "Train workforce on security policies, phishing and password hygiene.",
     "Implemented", "docs/audit/training-completion-2026.csv",
     "New-hire training completed within 30 days for all 25 staff."),
    ("ADM-06", "Administrative", "164.308(a)(6)", "Security Incident Procedures",
     "Identify, respond to and mitigate security incidents affecting ePHI.",
     "Implemented", "docs/playbooks/",
     "Playbooks cover snooping, bulk export and terminated-user scenarios."),
    ("ADM-07", "Administrative", "164.308(a)(7)", "Contingency Plan",
     "Establish data backup, disaster recovery and emergency-mode plans.",
     "Partial", "docs/audit/bcp-test-2026.md",
     "DR test restored EHR in 6h; RTO target is 4h — not yet met."),
    ("ADM-08", "Administrative", "164.308(a)(8)", "Evaluation",
     "Periodically evaluate technical and non-technical controls.",
     "Implemented", "docs/audit/annual-evaluation-2026.md", ""),
    ("ADM-09", "Administrative", "164.308(a)(1)(ii)(D)", "Business Associate Agreements",
     "Obtain satisfactory assurances (BAA) from business associates handling ePHI.",
     "Partial", "docs/audit/baa-register.csv",
     "1 of 6 vendors (billing) has an unsigned BAA renewal."),
    ("ADM-10", "Administrative", "164.308(a)(1)", "Sanction Policy",
     "Apply sanctions against workforce members who fail to comply.",
     "Implemented", "docs/policies/sanction-policy.md", ""),
    ("ADM-11", "Administrative", "164.308(a)(1)", "Incident Response Plan",
     "Documented response plan incl. breach risk assessment workflow.",
     "Implemented", "docs/playbooks/breach-assessment.md",
     "Breach assessment is general information, not legal advice."),
    ("ADM-12", "Administrative", "164.308(a)(3)(ii)(B)", "Access Termination",
     "Terminate access when employment or need ends.",
     "Not Implemented", "docs/audit/access-termination-log.csv",
     "No automated deprovisioning; manual process missed 1 account."),
    # ---- Physical safeguards (6) ----
    ("PHY-01", "Physical", "164.310(a)(1)", "Facility Access Controls",
     "Limit physical access to facilities housing ePHI systems.",
     "Implemented", "docs/audit/facility-access-log.csv", ""),
    ("PHY-02", "Physical", "164.310(a)(2)(iii)", "Access Control and Validation",
     "Control and validate access to facilities based on role.",
     "Implemented", "docs/audit/badge-access-review.csv", ""),
    ("PHY-03", "Physical", "164.310(b)", "Workstation Use",
     "Restrict use of workstations that access ePHI to authorised purposes.",
     "Partial", "docs/audit/workstation-inventory.csv",
     "4 shared workstations lack individual login enforcement."),
    ("PHY-04", "Physical", "164.310(c)", "Workstation Security",
     "Restrict physical access to workstations (locks, positioning).",
     "Implemented", "docs/audit/workstation-security-check.csv", ""),
    ("PHY-05", "Physical", "164.310(d)(1)", "Device and Media Controls",
     "Govern receipt, removal and disposal of hardware/media with ePHI.",
     "Partial", "docs/audit/media-disposal-log.csv",
     "2 decommissioned laptops await certified disposal."),
    ("PHY-06", "Physical", "164.310(d)(2)(iii)", "Media Re-use / Disposal",
     "Remove ePHI from media before re-use or disposal.",
     "Implemented", "docs/audit/media-wipe-certificates.csv", ""),
    # ---- Technical safeguards (12) ----
    ("TEC-01", "Technical", "164.312(a)(1)", "Access Control",
     "Permit access to ePHI only by authorised persons/systems.",
     "Partial", "docs/audit/access-control-assessment.csv",
     "Out-of-unit access detected in incident scenario (see AL-HS-01)."),
    ("TEC-02", "Technical", "164.312(a)(2)(i)", "Unique User Identification",
     "Assign a unique name/number to identify each ePHI user.",
     "Implemented", "docs/audit/user-inventory.csv",
     "25 users, each with a unique ID; no shared clinical logins."),
    ("TEC-03", "Technical", "164.312(a)(2)(ii)", "Emergency Access Procedure",
     "Establish procedures to obtain ePHI during an emergency.",
     "Implemented", "docs/policies/emergency-access.md", ""),
    ("TEC-04", "Technical", "164.312(a)(2)(iii)", "Automatic Logoff",
     "Terminate an electronic session after a predetermined inactivity period.",
     "Implemented", "docs/audit/session-timeout-config.txt",
     "15-minute inactivity timeout enforced on EHR workstations."),
    ("TEC-05", "Technical", "164.312(a)(2)(iv)", "Encryption and Decryption",
     "Encrypt ePHI at rest and decrypt only as authorised.",
     "Partial", "docs/audit/encryption-status.csv",
     "Backup tapes encrypted; 2 legacy file shares unencrypted (see ENC)."),
    ("TEC-06", "Technical", "164.312(b)", "Audit Controls",
     "Record and examine activity in systems containing ePHI.",
     "Implemented", "data/",
     "EHR access logs ingested and monitored by HealthShield detection."),
    ("TEC-07", "Technical", "164.312(c)(1)", "Integrity Controls",
     "Protect ePHI from improper alteration or destruction.",
     "Implemented", "docs/audit/integrity-checks.csv",
     "Checksums on EHR database backups; tamper-evident logging."),
    ("TEC-08", "Technical", "164.312(d)", "Person or Entity Authentication",
     "Verify that a person/system seeking access is who they claim to be.",
     "Partial", "docs/audit/auth-assessment.csv",
     "Passwords only for clinical staff; MFA rolled out to IT/admin only."),
    ("TEC-09", "Technical", "164.312(e)(1)", "Transmission Security",
     "Protect ePHI transmitted over a network from unauthorised access.",
     "Implemented", "docs/audit/tls-config.csv",
     "TLS 1.2+ enforced for EHR and HL7 interfaces."),
    ("TEC-10", "Technical", "164.312(e)(2)(ii)", "Encryption (Transmission)",
     "Encrypt ePHI whenever deemed appropriate during transmission.",
     "Implemented", "docs/audit/tls-config.csv", ""),
    ("TEC-11", "Technical", "164.312(a)(1)", "Access Establishment and Modification",
     "Establish, document and review access to ePHI.",
     "Partial", "docs/audit/access-reviews/",
     "Quarterly access reviews in progress; 4 reviews pending attestation."),
    ("TEC-12", "Technical", "164.312(b)", "Audit Log Review",
     "Review audit logs regularly for anomalous access.",
     "Implemented", "docs/audit/log-review-2026.md",
     "Weekly review; HealthShield alerts feed the review process."),
]


def get_controls() -> list[HIPAAControl]:
    return [HIPAAControl(*row) for row in _CONTROL_ROWS]


def control_summary(controls) -> dict:
    total = len(controls)
    by_family = {}
    by_status = {"Implemented": 0, "Partial": 0, "Not Implemented": 0}
    for c in controls:
        by_family.setdefault(c.family, {"total": 0, "implemented": 0})
        by_family[c.family]["total"] += 1
        if c.status == "Implemented":
            by_family[c.family]["implemented"] += 1
        by_status[c.status] += 1
    return {
        "total": total,
        "by_family": by_family,
        "by_status": by_status,
        "implemented_pct": round(100 * by_status["Implemented"] / total, 1) if total else 0.0,
    }


def open_gaps(controls) -> list[HIPAAControl]:
    return [c for c in controls if c.status in ("Partial", "Not Implemented")]
