# Human dual-reach how-to (Phase 2)

**Gate:** 20 dual-reviewed pairs · dual-agree accuracy ≥ **95%** vs `engExpected` · **zero** false not-reachable (humans say `not_reachable` when engExpected is `reachable`).

**File:** `evals/dual-reach/pairs.json` · **Command:** `npm run eval:dual-reach`

## Before you start

1. Confirm packets: `npm run eval:dual-reach:validate`
2. Export worksheets: `npm run eval:dual-reach:worksheets` → `evals/dual-reach/out/worksheets/` (use `INDEX.md` as the slot checklist)
3. Do **not** open `benchmarks/reach/cases.py` or `pairs.json` `engExpected` while judging — those leak the lab label.

## Steps

1. For each worksheet `slot-NN-REA-NN/`, inspect `project/` and `case-meta.json` (symbols + kind only).
2. Two distinct reviewers independently choose `reachable`, `not_reachable`, or `unknown`.
3. Fill worksheet `judgment-template.json` (preferred) **or** set `status` to `reviewed` in `pairs.json` with both reviewer objects (`id` + `label`).
4. Record disagreements in `notes` (disagreement → pair does not count as dual-agree; complete set must dual-agree).
5. If using worksheets: `npm run eval:dual-reach:progress` then `npm run eval:dual-reach:import` (skips incomplete; never invents labels).
6. Run `npm run eval:dual-reach` and keep the JSON report.

## Eng packet maintenance

```bash
npm run eval:dual-reach:generate      # refresh packets from cases.py (no labels in packets)
npm run eval:dual-reach:validate
npm run eval:dual-reach:worksheets
npm run eval:dual-reach:progress      # readyToImport vs incomplete; also writes out/worksheets/PROGRESS.md
npm run eval:dual-reach:smoke-import  # dry-run import path; never writes labels (pending stays 20)
npm run eval:dual-reach:import        # merge filled worksheets → pairs.json
```

## Outcomes

| Result | Meaning |
|---|---|
| Incomplete | `exitClaim: false` — harness OK, humans still open |
| Complete ≥95% dual-agree, FNR=0 | `exitClaim: true` — still need blind reviews, customers, OCI for Built |
| Complete below gate | exit 1 — fix labels or investigate engine |

## Honesty

Phase 2 is **Built** via waiver. Dual-reach alone does not invent `partnerExitClaim: true`. Sibling diligence: [blind-review-howto.md](blind-review-howto.md), ≥3 customers, [oci-sandbox-soak-runbook.md](oci-sandbox-soak-runbook.md). Scorecard: exit-gates-status.md.
