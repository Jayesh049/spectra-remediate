# Vulnerable MEAN demo

Intentionally vulnerable Node (+ Angular-style) teaching server for SPECTRA SAST. **Do not deploy.**

## Contents

| Path | Role |
|---|---|
| `server.js` | Planted query/injection and insecure-default patterns |
| `package.json` | Minimal Node deps for local install/scan |

## Operator walkthrough

1. From repo root: `npm run pack:samples` → `samples/zips/vulnerable-mean.zip`.
2. Console → `/security` → upload the zip (same flow as the MERN sample).
3. Compare findings against the MERN twin to exercise multi-stack triage.
4. Guide: `docs/ops/console/security.md`.

Peer pattern: Snyk/Semgrep demo apps — teaching only; never treat as partner soak evidence.
