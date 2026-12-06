# SPECTRA console operator guide

How to use the Built consoles day-to-day. Patterned after Snyk / Semgrep / Checkmarx get-started flows: **prerequisites → open surface → do one job → verify → honesty limits**.

**Live badges:** Phases **0–8 Built** (some via human waiver). Diligence fill remains recommended. Never invent `partnerExitClaim: true`.

| Console | Phase | Guide |
|---|---|---|
| `/security` | 2 | [console/security.md](console/security.md) |
| `/edgemap` · `/alerts` · `/shield` | 3 | [console/edgemap.md](console/edgemap.md) |
| `/incidents` · `/entities` | 4 | [console/incidents.md](console/incidents.md) |
| `/agent` · `/approvals` | 5 | [console/agent.md](console/agent.md) · [console/approvals.md](console/approvals.md) |
| `/response` | 6 | [console/response.md](console/response.md) |
| `/enterprise` | 7 | [console/enterprise.md](console/enterprise.md) |
| `/exit` | 8 | [console/exit.md](console/exit.md) |
| `/settings` | cross | [console/settings.md](console/settings.md) |

## Prerequisites (local)

```bash
npm run db:pg          # embedded Postgres :5433
npm run db:migrate
npm run seed           # if available in package scripts
npm run dev:api        # :4000
npm run dev:web        # :3000
```

Sign in with the seeded demo user (see root README). Phase board: `npm run phase:next`.

## Sample apps to scan

Index: [samples/README.md](../../samples/README.md). Pack zips: `npm run pack:samples`.

| Sample | Typical console |
|---|---|
| `vulnerable-{mern,mean,dotnet}` zips | `/security` |
| `edgemap-openapi-fixture/` | `/edgemap` |
| `constellate-alert-pack/` | `/incidents` · `/entities` |
| `spectra-mcp/` | `/agent` + Cursor MCP |
| `response-playbook-fixture/` | `/response` |
| `newman/` | API-client import |

## Diligence vs Built

Drop real evidence under [`diligence/`](../../diligence/README.md) (peer-style checklists per phase 2–8). Scorecard: exit-gates-status.md. Synthetic training fixtures (demo only): [synthetic-training-fixtures.md](synthetic-training-fixtures.md). Partner board: preview-partner-closeout.md. Never invent `partnerExitClaim: true`.

## Failures

| Symptom | Check |
|---|---|
| Badges all Preview / offline | API `:4000` up; JWT present; UI falls back to Built 0–8 via `defaultPhaseStatus` |
| Empty findings / incidents | Seed + migrate; upload a sample zip; create alerts before correlate |
| Live `:3000` chunk 404 / unstyled rail | Stop `dev:web`, delete `apps/web/.next`, restart; hard-refresh. Critical shell CSS is inlined in `layout.tsx` as a fallback. `npm run e2e` remains console authority |
| Approvals / panels show Unauthorized | Stale JWT — sign out or re-login (`api()` clears token on 401). Confirm API `:4000` health |
| Partner panel empty | Expected when no nextPartnerAction / progress payloads |

## Verify (eng)

```bash
npm run e2e -- --rebuild
$env:SPECTRA_PHASE_GATES_SUITES='1'; npm run eval:phase-gates
npm run pack:samples
```

Architecture overlay (processes / trust zones): [architecture-map.md](../architecture/architecture-map.md).
