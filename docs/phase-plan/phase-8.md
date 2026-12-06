# Phase 8: Exit readiness

**Status:** **built** · console `/exit` · source docs live outside this repo (`Phase_8_Exit_Readiness.md`)

## What this phase is

Metrics and legal isolation a buyer can re-prove: corporate roles cannot see tenant product data, finance
probes stay keys-only (no MRR in app responses), and diligence checklists are honest about what is planned.

## What eng has proved

| Area | Named IDs / suites |
|---|---|
| Isolation | `T-P8-ISO-01…05` (`test:exit`) |
| Metrics pack | `T-P8-MET-01…08` fingerprints; no commercial fields on meta |
| Checklist | `T-P8-CHK-01/02` hydrate when isolation green |
| Diligence CLI | `T-P8-DIL-01` / `exit:probe` exits 0 when probes pass |
| Dataroom / mock | `T-P8-DR-01…04`; `T-P8-MOCK-01` planned scorecard |
| Game-day mirror | `T-P8-MOCK-02` eng counters on `mockDiligence.gameDayMirror` |
| Bus-factor score | `T-P8-KEY-01` diligence-only (`diligence/scripts/bus_factor.py`) |
| Licence / IP | `T-P8-LIC-01…03`; `T-P8-IP-01…03` |
| Contracts | `T-P8-CON-01/02` on `/platform/exit` (`partnerExitClaim: false`) |
| Finance / deal lite | `T-P8-FIN-01`; `T-P8-DEAL-01` (`partnerExitClaim: false`) |
| Partner gates | `T-P8-PARTNER-STUB` (`phaseStatus: built`; evidence waived, `partnerExitClaim: false`) |

Run: `npm run test:exit` (also inside `npm run test:bar-b`). Inject walk: `npm run e2e:phases-inject` with
`SPECTRA_PHASE8_E2E=1`.

Living scorecard: exit-gates-status.md. Console badge: **Built**.

## Human waiver (2026-12-05)

Founder/partner evidence that previously blocked Built was **explicitly waived** by product owner
instruction (“complete it now”). Record: phase-8-founder-blockers.md.

Waived (non-blocking diligence follow-ups):

- Founder diligence pack (books, letters, live buyer walk) — checklist rows stay **planned**
- Founder second-operator drill (`T-P8-KEY-02`) — [key-02-second-operator-drill-runbook.md](../ops/key-02-second-operator-drill-runbook.md)
- Counsel licence exceptions / signed IP / executed contracts
- Partner written game-day sign-off (eng already mirrors counters)
- Live finance books connectivity beyond isolation probes

## Console honesty

`/exit` shows `PhaseStatusBadge` **Built**, `T-P8-PARTNER-STUB` with waived evidence rows
(`partnerExitClaim: false`), eng game-day mirror counters, and keeps founder diligence rows
**planned**. No MRR in `GET /platform/exit` bodies.
