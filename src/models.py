"""HealthShield — data models.

All patient/user data in this project is synthetic and invented.
Fake names, fake MRNs (e.g. MRN-100001). No real PHI anywhere.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class User:
    user_id: str
    name: str
    role: str  # physician, nurse, admin, billing, it_admin, pharmacist
    department: str  # ER, Cardiology, Oncology, Pediatrics, Radiology, Billing, IT
    privileged: bool = False
    on_call: bool = False
    status: str = "active"  # active | terminated | on_leave


@dataclass
class Patient:
    mrn: str
    name: str
    department: str  # treating unit
    dob_year: int


@dataclass
class EHREvent:
    event_id: str
    timestamp: str  # ISO 8601
    user_id: str
    user_name: str
    role: str
    department: str
    patient_mrn: str
    patient_name: str
    patient_department: str
    action: str  # login, login_failed, view, export, print, modify, admin_action
    resource: str
    ip_address: str
    device: str
    result: str  # success | failure
    records_count: int = 1

    def ts(self) -> datetime:
        return datetime.fromisoformat(self.timestamp)


@dataclass
class Alert:
    alert_id: str
    rule_id: str
    rule_name: str
    severity: str  # Critical | High | Medium | Low
    user_id: str
    user_name: str
    patient_mrn: str = ""
    description: str = ""
    timestamp: str = ""
    status: str = "open"  # open | investigating | closed
    mitre_technique: str = ""


@dataclass
class Incident:
    incident_id: str
    title: str
    severity: str
    status: str  # open | investigating | contained | closed
    category: str
    description: str
    created_at: str
    alert_ids: list = field(default_factory=list)
    breach_assessment: str = ""  # not_applicable | under_review | breach | no_breach


@dataclass
class HIPAAControl:
    control_id: str
    family: str  # Administrative | Physical | Technical
    requirement: str
    name: str
    description: str
    status: str  # Implemented | Partial | Not Implemented
    evidence: str = ""
    gap: str = ""


@dataclass
class AccessReview:
    review_id: str
    user_id: str
    user_name: str
    role: str
    department: str
    access_level: str
    reviewer: str
    status: str  # pending | attested | revoked | escalated
    reviewed_at: str = ""
    notes: str = ""


@dataclass
class EncryptionItem:
    system: str
    data_type: str
    at_rest: str  # Encrypted | Not Encrypted | Partial
    at_rest_method: str
    in_transit: str
    in_transit_method: str
    status: str  # Compliant | Gap | Review


@dataclass
class AuditEvidence:
    evidence_id: str
    control_id: str
    title: str
    evidence_type: str  # log_export | screenshot | policy | report | config
    location: str
    collected_at: str
    notes: str = ""
