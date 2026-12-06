# Vulnerable .NET demo

Intentionally vulnerable .NET API snippets for SPECTRA SAST. **Do not deploy.**

## Contents

| Path | Role |
|---|---|
| `VulnerableApi.csproj` | Project shell for scanner ingest |
| `VulnerableQueries.cs` | Planted query / injection patterns |

## Operator walkthrough

1. From repo root: `npm run pack:samples` → `samples/zips/vulnerable-dotnet.zip`.
2. Console → `/security` → upload the zip (or scan the folder path).
3. Optional lab score: `npm run bench:dotnet-lab` / `npm run test:dotnet-lab-score` (labelled floors only).
4. Guide: `docs/ops/console/security.md`.

Peer pattern: Checkmarx/Semgrep language corpora — teaching only; not partner exit evidence.
