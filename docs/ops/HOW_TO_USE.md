# How to use SPECTRA (operator)

Phases **0–8 are Built** (some via human waiver). Diligence fill is still recommended. Never invent `partnerExitClaim: true`.

Full day-to-day guide: [console-operator-guide.md](console-operator-guide.md).

## Fast path

1. Start API + web (`npm run db:pg` · migrate · `dev:api` · `dev:web`).
2. Sign in with the seeded demo user.
3. Pick one console job:

| Job | Route | First action |
|---|---|---|
| Scan / findings | `/security` | Connect or upload a project → scan |
| API map | `/edgemap` | Project id → compute EDGEMAP / OpenAPI |
| Correlate | `/incidents` | Select alerts → open incident |
| Investigate | `/agent` | Start run (optional incident) |
| Contain | `/response` | Create playbook → dry-run |
| Enterprise | `/enterprise` | Domains / SCIM / roles |
| Exit readiness | `/exit` | Read diligence stubs only |
| Settings | `/settings` | Phase board + kill-switch / AI policy |

## Samples

- Index: [samples/README.md](../../samples/README.md)
- Pack zips: `npm run pack:samples`
- Fixtures: `samples/edgemap-openapi-fixture/`, `samples/constellate-alert-pack/`, `samples/response-playbook-fixture/`, `samples/spectra-mcp/`, `samples/newman/`
- Diligence drops (blank until real): `diligence/phase-{2..8}/`

## Verify (eng)

```bash
npm run e2e -- --rebuild          # Chrome console proof (own DB on :5433)
$env:SPECTRA_PHASE_GATES_SUITES='1'; npm run eval:phase-gates
npm run pack:samples
```

## Honesty

Scorecard: exit-gates-status.md. Synthetic demos only: [synthetic-training-fixtures.md](synthetic-training-fixtures.md). Never set `partnerExitClaim: true` from synthetic or blank diligence packs.
