# Playbook: Bulk PHI export

**Scenario (synthetic):** A billing user exports 87 patient records in a
single export; a privileged IT admin exports 120 records after hours.

## Detection
- Rule HS-07 Bulk PHI Export (Critical, MITRE T1041) — single export of
  ≥50 records.
- Rule HS-05 Privileged Account Anomaly (Critical, T1078) — privileged
  account bulk export or after-hours admin action.
- SPL: `spl/queries/q04_bulk_phi_export.spl`, `q09_export_by_department.spl`

## Triage steps
1. Confirm the export size, user, time, source IP and destination.
2. Ask the user/manager for the business purpose (e.g. reporting, migration).
   A legitimate bulk export is normally scheduled, documented and approved.
3. Check whether the records left the network (DLP / proxy logs) — in this
   lab, that data does not exist; note it as an evidence gap.
4. Check the user's export history: one-off vs recurring pattern.

## Containment
- Disable the export function for the account pending review.
- If data left the organisation, escalate immediately to the Privacy
  Officer and open a breach assessment.

## Closure criteria
- Purpose verified or incident declared, export capability re-scoped
  (role-based export limits), TEC-05/TEC-01 remediation items created.
