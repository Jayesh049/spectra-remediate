# Vulnerable AI Agent Demo

Intentionally vulnerable AI agent demo for SPECTRA SAST verification. Do not deploy.

This minimal project contains four deliberate LLM/Agentic/MCP security issues aligned with OWASP LLM Top 10 (2026), OWASP Agentic Top 10 (2026), and OWASP MCP Top 10:

1. `agent.ts` — Untrusted request field concatenated into system prompt (`LLM01:2026` / `ASI01` / `CWE-1427`)
2. `agent.ts` — Unvalidated LLM output passed to `eval()` and SQL string interpolation (`LLM10:2026` / `ASI05` / `CWE-94`, `CWE-89`)
3. `agent.ts` — Unrestricted agent shell tool registered without approval/allowlist guard (`LLM03:2026` / `ASI02` / `CWE-732`)
4. `mcp.json` — Unpinned `npx` MCP package, plaintext `http://` remote MCP server, and poisoned `<IMPORTANT>` tool description (`MCP03:2025` / `LLM04:2026` / `ASI04` / `CWE-494`, `CWE-829`)
