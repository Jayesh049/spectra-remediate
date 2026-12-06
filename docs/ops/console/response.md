# Operator how-to: `/response` (Phase 6)

**Job:** Dry-run playbooks, kill switch, game-day stubs, expiry/drift sweep.

## Prerequisites

Local API + web + Postgres. Optional fixture: [samples/response-playbook-fixture/](../../../samples/response-playbook-fixture/).

## Walkthrough

1. Open **Response** → `/response`. Confirm Phase 6 **Built**.
2. Review dry-run ledger; export CSV/JSON (`ops evidence not filed` on pack).
3. Protected targets list/add.
4. Game-day API stub — badge shows `stub pass` or `diligence open`; do not treat eng stub as partner witness.
5. Run **sweep** (`response-sweep-run`) — eng stub; diligence for partner expiry/drift exercises.
6. Pages stub (`response-pages`) for rate-limit on-call queue.
7. Eng: `npm run test:response` · `npm run test:seal`.

## Diligence

phase6-partner-dry-run-gameday-runbook.md · phase6-partner-evidence.md · `diligence/phase-6/`

## Failures

| Symptom | Check |
|---|---|
| Live apply blocked | Kill switch ON — dry-run preview still works |
| Game-day diligence open | Expected until partner staging sign-off |
| Empty ledger | Run a dry-run plan first |

## Honesty

Phase Built via scorecard. Partner dry-run / staging game-day still recommended. Never invent partner witness.
