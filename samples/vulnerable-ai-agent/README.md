# Vulnerable AI Agent Demo

Intentionally vulnerable AI agent demo for SPECTRA SAST verification. **Do not deploy.**

Four deliberate LLM/Agentic/MCP issues aligned with OWASP LLM Top 10 (2026), OWASP Agentic Top 10 (2026), and OWASP MCP Top 10:

| # | Path | Issue |
|---|---|---|
| 1 | `agent.ts` | Untrusted request field concatenated into system prompt (`LLM01:2026` / `ASI01` / `CWE-1427`) |
| 2 | `agent.ts` | Unvalidated LLM output passed to `eval()` and SQL string interpolation (`LLM10:2026` / `ASI05` / `CWE-94`, `CWE-89`) |
| 3 | `agent.ts` | Unrestricted agent shell tool without approval/allowlist (`LLM03:2026` / `ASI02` / `CWE-732`) |
| 4 | `mcp.json` | Unpinned `npx` MCP package, plaintext `http://` remote MCP, poisoned `<IMPORTANT>` tool description (`MCP03:2025` / `LLM04:2026` / `ASI04` / `CWE-494`, `CWE-829`) |

## Operator walkthrough

1. Point a `/security` project scan at this folder (not packed into the three main zips).
2. Triage LLM/agentic/MCP findings; do not treat them as partner MCP adoption evidence.
3. For safe MCP client wiring, use `samples/spectra-mcp/` instead.
4. Guide: `docs/ops/console/security.md` · MCP partner setup: `docs/phase-plan/mcp-partner-setup.md`.

Peer pattern: OWASP LLM/Agentic teaching corpora — local only; `partnerExitClaim` stays false.
