# How to use SPECTRA Remediate

Short operator path. Full console guides: [docs/ops/console-operator-guide.md](docs/ops/console-operator-guide.md).

## 1. Run locally

```bash
npm run db:pg
npm run db:migrate
npm run seed          # if present
npm run dev:api       # :4000
npm run dev:web       # :3000
```

Sign in with the seeded demo account (root README).

## 2. Scan a sample app

```bash
npm run pack:samples
```

Open `/security` → upload a zip from `samples/zips/` or point at `samples/vulnerable-*`. Index: [samples/README.md](samples/README.md).

Phase fixtures (synthetic demos, not partner evidence):

| Sample | Console |
|---|---|
| `samples/edgemap-openapi-fixture/` | `/edgemap` |
| `samples/constellate-alert-pack/` | `/incidents` |
| `samples/response-playbook-fixture/` | `/response` |
| `samples/spectra-mcp/` | `/agent` + Cursor MCP |

## 3. Use each Built console

| Go to | Do this |
|---|---|
| `/security` | Triage findings, risk, fix/twin |
| `/edgemap` | Compute API map; check `/alerts` + `/shield` |
| `/incidents` | Group alerts; walk `/entities` |
| `/agent` | Start investigation; approve in `/approvals` |
| `/response` | Dry-run / kill-switch / sweep stubs |
| `/enterprise` | Domains, SSO mock, bindings |
| `/exit` | Isolation / dataroom lite / diligence stubs |
| `/settings` | Phase board + policies |

## 4. Phase board

```bash
npm run phase:next
npm run phase:status
```

Phases **0–8 are Built**. Diligence packs under `diligence/phase-*` and `evals/*/partner-measurements.json` stay blank until real evidence — do not invent `partnerExitClaim: true`. Synthetic demos: [docs/ops/synthetic-training-fixtures.md](docs/ops/synthetic-training-fixtures.md).

## 5. Eng proof

```bash
npm run e2e -- --rebuild              # console authority (own DB :5433)
$env:SPECTRA_PHASE_GATES_SUITES='1'   # PowerShell
npm run eval:phase-gates
npm run pack:samples
```

Needs Postgres on `:5433` for suite inclusion. Day-to-day console how-tos: [docs/ops/console-operator-guide.md](docs/ops/console-operator-guide.md). Processes / trust zones: [docs/architecture/architecture-map.md](docs/architecture/architecture-map.md).

If live `:3000` looks unstyled: stop `dev:web`, delete `apps/web/.next`, restart, hard-refresh. Stale session → re-login (401 clears the token).
