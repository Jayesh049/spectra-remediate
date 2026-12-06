# Blind review harness (WP-A4.6 / Phase 2 exit)

Records human judgments that verified fixes were mergeable without changes.
The Phase 2 exit gate needs **≥80% mergeable** on a **20-fix** blind review with two reviewers.

## Eng vs human

| Piece | Owner |
|---|---|
| Packets under `packets/` + `fix-catalog.json` | Engineering |
| This harness (`reviews.json` + `npm run eval:blind`) | Engineering |
| Filling 20 dual-reviewer judgments | Humans / partners |
| Flipping Phase 2 badge to **built** | Only when this eval reports `exitClaim: true` **and** other Phase 2 gates clear |

## Packet layout

Each `packets/<fixId>/` contains:

- `diff.patch` — unified diff of the candidate fix
- `twin-summary.json` — synthetic twin counts (no merge label)
- `SECURITY_CHANGES.md` / `pr-body.md` — reviewer-facing notes
- `REVIEWER.md` — blind instructions

Commands:

```bash
npm run eval:blind:validate
npm run eval:blind:worksheets
npm run eval:blind:progress
npm run eval:blind:import
npm run eval:blind:generate   # only when refreshing the corpus
npm run eval:blind            # validate + score reviews.json
```

## How to record

Full human checklist: [docs/ops/blind-review-howto.md](../../docs/ops/blind-review-howto.md).

**Preferred (worksheets):**

1. `npm run eval:blind:worksheets` → use `out/worksheets/INDEX.md`.
2. Fill each slot’s `judgment-template.json` (two distinct reviewers + boolean mergeable).
3. `npm run eval:blind:progress` (writes `PROGRESS.md`) → `npm run eval:blind:import` → `npm run eval:blind`.

**Alternate:** edit slots in `reviews.json` directly (`pending` → `reviewed` with both reviewer objects), then `npm run eval:blind`.

## Scoring

- Incomplete (<20 reviewed): exit **0**, `exitClaim: false` — honest incomplete, does not fail CI.
- Complete and mergeable rate ≥ 0.8: exit **0**, `exitClaim: true`.
- Complete and mergeable rate < 0.8: exit **1**.
- Malformed rows or missing packets: exit **1**.
