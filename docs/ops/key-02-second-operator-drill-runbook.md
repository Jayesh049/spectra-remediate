# KEY-02 second-operator drill runbook (Phase 8 — founder)

**Status:** engineering runbook stub. Phase 8 is **Built** via human waiver 2026-12-05; this drill remains a **recommended** diligence follow-up (non-blocking). Eng `T-P8-KEY-01` passes in CI; KEY-02 itself is still founder-owned.

**Owner:** founder / ops lead (not the primary author of the critical path).  
**Eng proxy:** `T-P8-KEY-01` (diligence-only `diligence/scripts/bus_factor.py`) measures git second-operator coverage — it does **not** satisfy KEY-02.  
**Goal:** Prove a second human can operate and recover critical paths without the primary owner.

## Prerequisites

1. `T-P8-KEY-01` score recorded (share of critical paths with ≥2 git authors).
2. Access to staging (or a dedicated drill environment), not production customer data.
3. Written list of critical paths (deploy, rollback, restore, SEAL approve, kill switch, audit verify).

## Drill steps

1. Nominate operator B (must not be the usual owner for that path).
2. For each critical path, operator B executes the documented procedure while owner A observes silently.
3. Record: start/end time, success/fail, missing docs, and any break-glass used.
4. File the dated drill note in the diligence pack (dataroom slot or founder evidence folder).
5. Open follow-ups for any path that required owner A to intervene.

## Pass criteria

- Every listed critical path completed by operator B without owner A stepping in.
- Evidence note dated and stored; checklist KEY-02 can move from planned → met by a human.

## Honesty

Do not mark Phase 8 **built** on KEY-01 alone. Scorecard: exit-gates-status.md · phase-8-founder-blockers.md.
