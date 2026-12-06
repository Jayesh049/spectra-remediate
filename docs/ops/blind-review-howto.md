# Blind review how-to (Phase 2 exit — human)

**Owner:** two independent reviewers (not the fix author).  
**Eng harness:** `evals/blind-review/` · `npm run eval:blind`  
**Gate:** ≥80% dual-agree mergeable on **20** verified fixes · `exitClaim: true` only when complete.

## Before you start

1. Confirm eng suites green: `npm run eval:fix`, `npm run test:phase2`.
2. Confirm packets on disk: `npm run eval:blind:validate` (also runs inside `eval:blind`).
3. Export reviewer worksheets: `npm run eval:blind:worksheets` → `evals/blind-review/out/worksheets/` (use `INDEX.md` as the slot checklist).
4. Open `evals/blind-review/reviews.json` — judgments are still `pending`.

## Per fix (repeat ×20)

1. Open the matching worksheet folder (`slot-NN-twin-fix-NN/`) or `evals/blind-review/packets/<fixId>/`.
2. Read `diff.patch`, `SECURITY_CHANGES.md`, `pr-body.md`, and `twin-summary.json` only.
3. Reviewer A and Reviewer B **separately** decide: mergeable without changes? (`true` / `false`).
4. Fill the worksheet `judgment-template.json` (preferred) **or** edit the matching slot in `reviews.json`:
   - `"status": "reviewed"`
   - `"fixId": "twin-fix-NN"` (keep catalog id)
   - `"reviewerA": { "id": "<name-or-email>", "mergeableWithoutChanges": true|false }`
   - `"reviewerB": { "id": "<other>", "mergeableWithoutChanges": true|false }`
   - optional `"notes"` if they disagree
5. Reviewers must be **distinct** ids.
6. If using worksheets: `npm run eval:blind:progress` then `npm run eval:blind:import` (skips incomplete; never invents judgments).

## Score

```bash
npm run eval:blind:progress # readyToImport vs incomplete; also writes out/worksheets/PROGRESS.md
npm run eval:blind:import   # optional — merge worksheets → reviews.json
npm run eval:blind
```

| Outcome | Meaning |
|---|---|
| Incomplete | CI stays green; diligence exitClaim stays false (badge already Built via scorecard) |
| Complete ≥80% dual-yes | `exitClaim: true` — still need customers + OCI for Built |
| Complete &lt;80% | eval exits 1 — fix quality gate failed |

## Eng packet maintenance

```bash
npm run eval:blind:generate      # regenerate synthetic packets + fix-catalog.json
npm run eval:blind:validate      # assert all 20 packets exist
npm run eval:blind:worksheets    # copy reviewer worksheets (gitignored under out/)
npm run eval:blind:smoke-import  # dry-run import path; never writes reviews (pending stays 20)
```

## Honesty

Phase 2 is **Built** via scorecard. Filling `exitClaim` alone does not invent filed ops evidence. Remaining diligence: ≥3 paying customers; live OCI soak ([oci-sandbox-soak-runbook.md](oci-sandbox-soak-runbook.md)). Scorecard: phase-gates-status.md.
