# Breach risk assessment workflow

> **General information only — not legal advice.** A breach determination
> and any notification decision must be made by the organisation's Privacy
> Officer and legal counsel. This document describes the workflow
> HealthShield supports; it does not make the determination.

## When it applies
When an incident involves unauthorised access to, use of, or disclosure of
protected health information (PHI) — for example the snooping and bulk
export scenarios in this lab.

## The four factors (45 CFR 164.402)
1. **Nature and extent of the PHI involved** — types of identifiers,
   sensitivity, number of individuals.
2. **The unauthorised person who used the PHI or to whom the disclosure
   was made** — insider vs external, known vs unknown.
3. **Whether the PHI was actually acquired or viewed** — logs showing
   record views vs a failed attempt.
4. **The extent to which the risk to the PHI has been mitigated** —
   account disabled, data recovered, access revoked.

## Workflow in HealthShield
1. Incident created from alerts (category "PHI access",
   `breach_assessment: under_review`).
2. Investigator records evidence for each of the four factors in the
   incident notes.
3. Privacy Officer records the determination: `breach` or `no_breach`
   (low probability of compromise).
4. If breach: notification workflow (individuals, HHS, media where
   required) is tracked outside this tool — HealthShield records only
   that the decision and dates exist.

## What HealthShield does NOT do
- It does not decide whether a breach occurred.
- It does not generate notification letters.
- It does not store real PHI, so no real breach can be assessed here.
