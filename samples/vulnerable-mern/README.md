# Vulnerable MERN demo

Intentionally vulnerable Node/Express (+ React-style) teaching app for SPECTRA SAST. **Do not deploy.**

## Contents

| Path | Role |
|---|---|
| `server.js` | Planted injection sinks, insecure defaults, missing auth checks |
| `package.json` | Minimal Node deps for local install/scan |

## Operator walkthrough

1. From repo root: `npm run pack:samples` → `samples/zips/vulnerable-mern.zip`.
2. Console → `/security` → create/upload project from the zip (or point a local path scan at this folder).
3. Triage findings; free-plan in-product fix stays in-session (no mistaken `fix_pr` gate).
4. Guide: `docs/ops/console/security.md`.

Peer pattern: Snyk/Semgrep “vulnerable demo app” — local teaching corpus, not partner evidence.
