# KEY-02 second-operator drill runbook (Phase 7 — ops)

**Status:** engineering runbook stub. Phase 7 is **Built** via human scorecard 2026-12-05; this drill remains a **recommended** follow-up evidence exercise (non-blocking). Eng `T-P7-KEY-01` (when recorded) measures git second-operator coverage — it does **not** satisfy KEY-02 by itself.

**Owner:** ops lead (not the primary author of the critical path).  
**Goal:** Prove a second human can operate and recover critical paths without the primary owner.

## Prerequisites

1. Written list of critical paths (deploy, rollback, restore, SEAL approve, kill switch, audit verify).
2. Access to staging (or a dedicated drill environment), not production customer data.

## Drill steps

1. Nominate operator B (must not be the usual owner for that path).
2. For each critical path, operator B executes the documented procedure while owner A observes silently.
3. Record: start/end time, success/fail, missing docs, and any break-glass used.
4. File the dated drill note in the ops evidence folder (gitignored `diligence/` slot when used).
5. Open follow-ups for any path that required owner A to intervene.

## Pass criteria

- Every listed critical path completed by operator B without owner A stepping in.
- Evidence note dated and stored; checklist KEY-02 can move from planned → met by a human on the living scorecard.

## Honesty

Do not mark Phase 7 **built** on eng stubs alone. Scorecard: `phase-gates-status.md` · `phase-7-partner-blockers.md` (when present under `diligence/phase-plan/`).