# Operator how-to: `/edgemap` · `/alerts` · `/shield` (Phase 3)

**Job:** Discover APIs (EDGEMAP), raise alerts, view edge Shield status.

## Prerequisites

Local API + web + Postgres. Optional OpenAPI fixture: [samples/edgemap-openapi-fixture/](../../../samples/edgemap-openapi-fixture/).

## Walkthrough

1. Open **Edgemap** → `/edgemap`. Badge Phase 3 **Built**; panels `edgemap-partner-gates`, `partner-blockers-panel`.
2. Compute EDGEMAP for a project (files / OpenAPI payload) via compute control.
3. Review verdicts / drift.
4. Open **Alerts** → create or list alerts for a project.
5. Open **Shield** → `/shield` (`shield-status`, `shield-enabled`, `shield-mode`, `shield-blocked`). Worker mode may still read stub; phase badge is Built.
6. Labelled floors: `npm run lab:attack` · `npm run bench:pulse-load` · `npm run test:shield`.

## Diligence

Live CH soak + collector + FP/day: `npm run eval:pulse-soak:partner` · phase3-partner-soak-evidence.md · `diligence/phase-3/`

## Failures

| Symptom | Check |
|---|---|
| Empty EDGEMAP | Project has files/OpenAPI; compute control completed |
| Shield blocked unexpected | Review mode + audit events; eng TC-SHIELD-001 is labelled only |
| Partner soak incomplete | Expected — fill partner-measurements; do not invent EPS |

## Honesty

Eng labelled floors ≠ live soak. `partnerExitClaim: false` until real measurements.
