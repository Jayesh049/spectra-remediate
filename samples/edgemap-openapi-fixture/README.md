# EDGEMAP OpenAPI fixture (Phase 3)

Synthetic OpenAPI document for local `/edgemap` compute demos (Checkmarx/Snyk-style sample project).

## Contents

| Path | Role |
|---|---|
| `openapi.json` | Routes including `/internal/debug` vs `/health` for drift demos |

## Operator walkthrough

1. Open console `/edgemap` (Phase 3 **Built**).
2. Compute EDGEMAP with this document as the OpenAPI input (or paste paths).
3. Compare verdicts for sensitive vs health routes.
4. Guide: `docs/ops/console/edgemap.md`.

**Honesty:** not live collector validation or 5k-eps CH soak evidence. `partnerExitClaim` stays false.
