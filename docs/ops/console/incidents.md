# Operator how-to: `/incidents` · `/entities` (Phase 4)

**Job:** Correlate alerts into readable incidents; walk entity neighborhoods.

## Prerequisites

Local API + web + Postgres. Prefer seeded alerts or [samples/constellate-alert-pack/](../../../samples/constellate-alert-pack/).

## Walkthrough

1. Open **Incidents** → list / create incident with selected alert IDs (omit free-text narrative so CONSTELLATE + evidence-checked fallback run).
2. Open incident detail: alerts table, **why-grouped** / `linked_by`, feedback kinds, partner gates (`partnerExitClaim: false`).
3. Open **Entities** → list; mark stop entities; set **Depth** / **Fanout**; run Neighborhood / Refresh walk.
4. Confirm Phase 4 badge **Built**. Scale eng bench: `npm run bench:graph-walk` · [phase4-graph-walk-10m-runbook.md](../phase4-graph-walk-10m-runbook.md).

## Diligence

Partner compression + time-saved letter: `npm run eval:compression:partner` · phase4-partner-evidence.md · `diligence/phase-4/`

## Failures

| Symptom | Check |
|---|---|
| Empty entities | Correlate alerts into an incident first so co-occurrence edges persist |
| No linked_by | Create from alerts with shared entity keys; see incident why-grouped panel |
| Walk empty | Select entity → Neighborhood; depth/fanout controls on the walk panel |

## Honesty

Synthetic `eval:compression` floor ≠ partner data. Do not invent letter text.
