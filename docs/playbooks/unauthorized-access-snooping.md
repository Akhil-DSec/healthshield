# Playbook: Unauthorised access to patient records (snooping)

**Scenario (synthetic):** A Cardiology nurse views Oncology patient records
she has no care relationship with. In the incident dataset this is Carla
Chen (u003) viewing 12 distinct Oncology records in under an hour.

## Detection
- Rule HS-01 Out-of-Unit Record Access (High, MITRE T1078) — fires per
  distinct patient when a physician/nurse accesses a record from another
  treating unit.
- Rule HS-02 Bulk Record Access (High, MITRE T1005) — fires when one user
  views >10 distinct patients in 60 minutes.
- SPL: `spl/queries/q02_out_of_unit_access.spl`, `q03_bulk_record_access.spl`

## Triage steps
1. Open the alerts in HealthShield (Alerts page) and confirm the user,
   the patients, and the time window.
2. Check the care-team roster: is the user assigned to any of these
   patients (covering, consult, transfer)? If yes, close as benign with
   the roster reference.
3. Check the user's own-unit access in the same window — normal clinical
   work looks like own-unit access; snooping looks like a burst of
   cross-unit views.
4. Interview the user and their manager; check whether the access was
   for a legitimate purpose (e.g. covering a colleague).
5. If no legitimate purpose: escalate to the Privacy Officer, preserve
   the EHR audit logs, and open an incident (INC).

## Containment
- Suspend the user's EHR access pending review if the pattern is ongoing.
- Do not delete logs; export the relevant events for the investigation file.

## Breach assessment
- Run the four-factor risk assessment in `docs/playbooks/breach-assessment.md`
  (nature/extent of PHI, who received it, whether it was actually viewed,
  mitigation). This is general information, not legal advice — the Privacy
  Officer / counsel decide notification.

## Closure criteria
- Investigation documented, access decision recorded (attested / revoked),
  coaching or sanction applied per policy, control gap (TEC-01 access
  scoping) logged as a remediation item.
