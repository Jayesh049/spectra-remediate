# Operator how-to: `/security` (Phase 2)

**Job:** Scan projects, triage findings by risk/reachability, preview PRs, track fix/twin attempts.

## Prerequisites

Local API + web + Postgres (see [console-operator-guide.md](../console-operator-guide.md)). Demo project after seed.

## Walkthrough

1. Open **Security** in the shell nav → `/security`.
2. Confirm **PhaseStatusBadge** Phase 2 shows **Built** (`PhaseStatusBadge` / partner gates panel `security-partner-gates`).
3. Review **Partner diligence** panel (`partner-blockers-panel`) for worksheet/closeout next actions — evidence still recommended.
4. Run or open a scan for a project; open a finding.
5. Use risk / triage / reachability panels on the finding detail.
6. Optional: enqueue a fix attempt / twin run; review status list.
7. Upload or scan a sample zip from `samples/` (`npm run pack:samples` first).

## Diligence (non-blocking)

- Blind + dual worksheets: `docs/ops/blind-review-howto.md`, `docs/ops/dual-reach-howto.md`
- Customers + OCI: `npm run eval:phase2-closeout:partner` → `evals/phase2-closeout/MISSING.md`

## Failures

| Symptom | Check |
|---|---|
| API errors / empty findings | API up on `:4000`, JWT present, migrate applied |
| Badge Preview offline | Settings fetch failed — fallback is Built 0–7 in `defaultPhaseStatus` |
| Partner panel empty | Expected only if no nextPartnerAction and no progress payloads |

## Honesty

Built may be via scorecard. `opsEvidenceFiled` stays **false** until real blind/dual/customers/OCI evidence.
