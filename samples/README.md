# SPECTRA sample repositories

Intentionally vulnerable / demo trees for local scans, MCP setup, and API-client import. **Do not deploy.**

| Sample | Purpose | Pack |
|---|---|---|
| [vulnerable-mern/](vulnerable-mern/) | Node/Express + React vuln demo | `zips/vulnerable-mern.zip` |
| [vulnerable-mean/](vulnerable-mean/) | Node + Angular-style vuln demo | `zips/vulnerable-mean.zip` |
| [vulnerable-dotnet/](vulnerable-dotnet/) | .NET vuln API queries | `zips/vulnerable-dotnet.zip` |
| [vulnerable-ai-agent/](vulnerable-ai-agent/) | LLM / agentic / MCP issues (OWASP LLM/Agentic/MCP) | — |
| [spectra-mcp/](spectra-mcp/) | Cursor MCP client sample for Phase 5 | — |
| [newman/](newman/) | Postman collection for console API-client import | — |
| [edgemap-openapi-fixture/](edgemap-openapi-fixture/) | Phase 3 OpenAPI for EDGEMAP compute demos | — |
| [constellate-alert-pack/](constellate-alert-pack/) | Phase 4 synthetic multi-alert correlation pack | — |
| [response-playbook-fixture/](response-playbook-fixture/) | Phase 6 dry-run shaped demo payload | — |

## Pack zips

```bash
npm run pack:samples
```

Rebuilds `samples/zips/*.zip` for upload/scan tests (zips may be gitignored).

## How SPECTRA uses them

1. Sign in to the console → `/security`.
2. Create/upload a project from a zip or point a scanner at the folder.
3. For MCP: copy `spectra-mcp/cursor-mcp.json` into Cursor MCP config (see README there).
4. For Newman: import `newman/demo.postman_collection.json` in the API-client workspace.
5. For agentic issues: open `vulnerable-ai-agent/` as a project folder and scan (see its README issue table).
6. Fixtures: paste/import edgemap OpenAPI on `/edgemap`, alert pack on `/incidents`, playbook shape on `/response`.

Peer pattern: Snyk/Semgrep “demo vulnerable apps” — local teaching corpora, not production evidence. Never treat sample scans as filed ops evidence.
