# SPECTRA MCP sample (Phase 5)

Cursor MCP client stub so a coding agent can call SPECTRA tools. **Teaching config only.**

## Contents

| Path | Role |
|---|---|
| `cursor-mcp.json` | Copy/adapt into Cursor MCP settings |

## Operator walkthrough

1. Read [mcp-partner-setup.md](../../docs/phase-plan/mcp-partner-setup.md).
2. Copy `cursor-mcp.json` into Cursor MCP config; set a real `SPECTRA_MCP_TOKEN` (never commit tokens).
3. Invoke a READ tool (`scan_diff` / `check_package`) once; keep the client log for diligence.
4. Contracts: `npm run test:mcp` · console guide: `docs/ops/console/agent.md`.

## Diligence

Weekly use + live MCP: `npm run eval:agent-adoption:partner` · `diligence/phase-5/`.

**Honesty:** shipping this sample ≠ partner MCP adoption. `partnerExitClaim` stays false until live partner use. Phase 5 is **Built** via waiver.
