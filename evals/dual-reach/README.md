# Dual-reach harness (WP-2.2 / Phase 2)

Records **human dual-reviewer** reachability labels on 20 synthetic REA cases.
`T-P2-REA-20` (`bench:reach` / `test:algorithms`) is the eng synthetic gate; this harness is the human dual-reach deliverable.

## Eng vs human

| Piece | Owner |
|---|---|
| Packets under `packets/` (no engExpected) | Engineering |
| This harness (`pairs.json` + `npm run eval:dual-reach`) | Engineering |
| Filling 20 dual-reviewer labels | Humans / partners |
| Flipping Phase 2 badge to **built** | Only when blind + dual-reach + customers + OCI (and other gates) clear |

## Packet honesty

Reviewer packets are exported from `benchmarks/reach/cases.py` **without** the lab `expected` label. Scorer-side `engExpected` remains only in `pairs.json`.

```bash
npm run eval:dual-reach:generate
npm run eval:dual-reach:validate
npm run eval:dual-reach:worksheets
npm run eval:dual-reach:progress
npm run eval:dual-reach:import
npm run eval:dual-reach
```

## How to record

Full checklist: [docs/ops/dual-reach-howto.md](../../docs/ops/dual-reach-howto.md).

**Preferred (worksheets):**

1. `npm run eval:dual-reach:worksheets` → use `out/worksheets/INDEX.md`.
2. Fill each slot’s `judgment-template.json` (two distinct reviewers + `reachable` \| `not_reachable` \| `unknown`).
3. `npm run eval:dual-reach:progress` (writes `PROGRESS.md`) → `npm run eval:dual-reach:import` → `npm run eval:dual-reach`.

**Alternate:** edit slots in `pairs.json` directly (`pending` → `reviewed` with both reviewer objects; do not consult `engExpected`), then `npm run eval:dual-reach`.

## Scoring

- Incomplete (&lt;20 reviewed): exit **0**, `exitClaim: false`.
- Complete, all dual-agree, accuracy vs `engExpected` ≥ 0.95, `false_not_reachable` = 0: `exitClaim: true`.
- Complete but gate miss: exit **1**.
- Missing packets: exit **1**.
