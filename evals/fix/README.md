# Fix / TWIN eval harness (WP-2.6 / WP-2.7)

Documents **TWIN-RUN** + **fix_attempt** gate expectations without claiming full Slice D coverage from smoke alone.

## What the gates require

| Outcome | Rule |
|---------|------|
| `verified` | `buildOk` and twin `benignPass` and `attackNeutralized` |
| `builds_but_unverified` | Build OK but twin incomplete (hostile attack survives or benign regresses) |
| `failed` | Sandbox build failed |
| PR / `applied` | **Only** from `verified` — broken or hostile twins never reach PR (`T-P2-SBX-05`) |

Labeled rows live in [`fixtures.json`](fixtures.json).

## Commands

```bash
# From repo root — deterministic twin/apply contract (no DB):
npm run eval:fix

# Full Phase 2 Slice D pack including DB + FakeSandbox worker (fix-attempt-twin):
npm run test:phase2 -w @aisecurity/api
# or: node --import tsx --import ./test/setup.ts --test test/fix-attempt-twin.test.ts
#     (from apps/api)

# WP-2.10 triage + injection + fix smoke:
npm run eval:wp210
```

## Honesty

- `eval:fix` exercises `decideTwinOutcome` + `assertCanApply` only. It does **not** substitute for `fix-attempt-twin.test.ts` (happy/hostile/broken paths, `runFixAttempt`, `markApplied`).
- Empty or missing fixtures exit non-zero — no false “all verified” ASR-style claims.