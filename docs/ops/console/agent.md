# Operator how-to: `/agent` · `/approvals` (Phase 5)

**Job:** Run investigation agent with SEAL approvals; optional MCP from coding agents.

## Prerequisites

Local API + web + Postgres. Optional: an existing incident id for scoped runs.

## Walkthrough

1. Open **Agent** → `/agent`. Tools load from `GET /platform/agent/tools` (`agent-partner-gates`).
2. Optionally pick an incident from the dropdown (from `/platform/incidents`), then **Start run**.
3. Watch timeline / budget meters; when awaiting approval, open **Approvals** — detailed SEAL walkthrough: [approvals.md](approvals.md).
4. Resume with exact args only — never approve invented args. Budget pause → **Resume budget**.
5. MCP sample: `samples/spectra-mcp/cursor-mcp.json` + [mcp-partner-setup.md](../../phase-plan/mcp-partner-setup.md).
6. Contracts: `npm run test:mcp` · `npm run test:agent`.

## Diligence

Weekly use + live MCP: `npm run eval:agent-adoption:partner` · phase5-partner-evidence.md · `diligence/phase-5/`

## Failures

| Symptom | Check |
|---|---|
| Empty incident dropdown | Create/correlate an incident first, or Refresh |
| ACT parked forever | Approve as a second user; resume with matching args + token |
| Budget paused | Use Resume budget panel (`agent-resume-budget`) |

## Honesty

`eval:agent` ASR/RC/cost ≠ partner adoption. Sample MCP config ≠ live partner use. `partnerExitClaim: false`.
