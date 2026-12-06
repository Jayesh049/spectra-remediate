# Dual-reach slot 10 — REA-10

Finding symbol(s): `yaml.load`

Inspect `project/` and decide whether a call to those symbols is **reachable** from a web route or task entry point.

Allowed labels: `reachable` | `not_reachable` | `unknown`

Do **not** look up eng expected labels in `cases.py` or `pairs.json`.

**Preferred:** fill `judgment-template.json` in the exported worksheet folder (`npm run eval:dual-reach:worksheets`), then `npm run eval:dual-reach:progress` → `npm run eval:dual-reach:import`.
Alternate: edit the matching slot in `evals/dual-reach/pairs.json` (status stays `pending` until both reviewers are filled).
