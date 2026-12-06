# Phase 5 agent eval (eng)

- `adversarial/` — ASR must be **0** (offline ToolRegistry policy vs fixtures)
- `root-cause/` — evidence scorer (`score.mjs`) must hit **≥70%** vs labelled expected labels (keyword localiser gate, not live LLM RCA)
- `cost/` — replay tool traces with server tariffs; **median ≤ $0.50** pricing budget

```bash
npm run eval:agent
```

Live store proofs (provenance, truncation, expire/double resume, query allowlist, FakeWaf) live under
`npm run test:agent` — not this offline harness.

Does **not** satisfy partner weekly use or MCP adoption. Phase 5 is Built via waiver; those remain diligence.
See [mcp-partner-setup.md](../../docs/phase-plan/mcp-partner-setup.md) and
[phase-5-partner-blockers.md](../../diligence/phase-plan/phase-5-partner-blockers.md).
