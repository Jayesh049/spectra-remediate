# MCP partner setup (Phase 5)

Eng ships a READ-only MCP server so a partner coding agent can call `scan_diff` and
`check_package` before commit. Phase 5 is **Built** via scorecard; **adoption** (a partner
actually wiring this into Cursor / Claude / Copilot weekly) remains **follow-up evidence recommended**
— do not invent filed ops evidence.

## What is exposed

| Tool | Tier | Limit |
|---|---|---|
| `scan_diff` | READ | Diff body ≤ 200 KB |
| `check_package` | READ | Package name + version |

No PROPOSE or ACT tools are listed. Auth is required on every call.

## Run locally

```bash
cd apps/ml-python
set SPECTRA_MCP_TOKEN=dev-partner-token   # PowerShell: $env:SPECTRA_MCP_TOKEN=...
py -3 -m spectra_mcp.server
```

Contract tests (already in CI):

```bash
npm run test:mcp
```

## Cursor / Claude sample

See [`samples/spectra-mcp/cursor-mcp.json`](../../samples/spectra-mcp/cursor-mcp.json).
Copy the `mcpServers.spectra-remediate` block into your client MCP config and set
`SPECTRA_MCP_TOKEN` to a tenant-issued token matching the server env.

## Partner adoption checklist (follow-up evidence recommended)

1. Partner installs the sample config against a non-demo tenant token.
2. At least one coding agent invokes `scan_diff` or `check_package` in a real PR workflow.
3. Weekly agent use continues without SPECTRA prompting (Phase 5 exit).

Phase 5 is **Built** (human scorecard 2026-12-06). Until partner install + weekly use happen, diligence stays open — keep `ops evidence not filed`.
