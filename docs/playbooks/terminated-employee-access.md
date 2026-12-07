# Playbook: Terminated employee account still active

**Scenario (synthetic):** Mike Ross (u021), a terminated Cardiology nurse,
successfully logs in to the EHR and views a patient record.

## Detection
- Rule HS-04 Terminated Employee Access (Critical, MITRE T1078) — any
  successful action by a user whose status is `terminated`.
- SPL: `spl/queries/q05_terminated_user_access.spl` (needs a
  `terminated_users.csv` lookup built from the HR feed).

## Triage steps
1. Confirm the termination date and the access time — same-day access can
   be a timing overlap; later access is a process failure.
2. Check what the account accessed and whether any data was exported.
3. Check whether other terminated accounts are still enabled (run the
   access review: `src/access_review.py`, review status).

## Containment
- Disable the account immediately; force session termination.
- Audit all accounts terminated in the last 90 days.

## Closure criteria
- Account disabled, access reviewed, root cause fixed: this is control
  ADM-12 (Access Termination — currently Not Implemented). Remediation:
  automate deprovisioning from HR termination events, target <4 hours.
