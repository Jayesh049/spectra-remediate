# Operator how-to: `/exit` (Phase 8)

**Job:** Isolation / finance keys / dataroom lite / contracts / diligence scorecard stubs for buyer readiness.

## Prerequisites

Local API + web + Postgres. Signed-in operator. No MRR/ARR expected in JWT.

## Walkthrough

1. Open **Exit** → `/exit`. Confirm Phase 8 **Built** (`defaultPhaseStatus(8)` offline fallback).
2. Read isolation booleans — no MRR/ARR in tenant JWT body.
3. Books connectivity + FIN-01 are keys-only probes (`not_connected` / env present) — never live OK from stub alone.
4. Dataroom lite: inventory hash, gaps, verify, gitleaks stub.
5. Game-day mirror on mock diligence stays planned until partner letter.
6. Partner gates panel: evidence rows waived; `partnerExitClaim: false`.
7. Eng: `npm run test:exit`.

## Diligence

[key-02-second-operator-drill-runbook.md](../key-02-second-operator-drill-runbook.md) · phase8-partner-evidence.md · `diligence/phase-8/`

## Failures

| Symptom | Check |
|---|---|
| Books `not_connected` | Expected without live finance env — keys-only probe |
| partnerExitClaim false badges | Correct honesty — do not invent letters/books |
| Diligence hooks planned | Fill `diligence/phase-8/` with real artifacts only |

## Honesty

Built via waiver. Founder books / KEY-02 / letters recommended. Never invent finance numbers.
