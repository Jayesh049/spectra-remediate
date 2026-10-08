# SPECTRA Remediate

Private AppSec product: **detect → explain → fix → human review → verify**.  
A finding is not fixed until it is proven fixed.

Version **0.1.0**. Proprietary — see [LICENSE](LICENSE).

## Two surfaces (linked)

| Surface | Path | Local URL | Role |
| --- | --- | --- | --- |
| **Home / hero** | `site/` | http://localhost:8080 | Public marketing page with the six-stage scroll hero |
| **Console** | `apps/web` + `apps/api` | http://localhost:3000 · API :4000 | Sign-in, Remediate, Security, Live, Downloads |

Flow for visitors:

1. Open the **hero** (`npm run site` → http://localhost:8080).
2. Click **Open the console** → `http://localhost:3000/login?next=/remediate`.
3. Sign in → land on **Remediate** and upload or analyze a project.

The hero entry URL is set in [`site/config.js`](site/config.js) (`SPECTRA_APP_ORIGIN`, default `http://localhost:3000`).  
The console “Back to the home page” link uses `NEXT_PUBLIC_MARKETING_URL` (default `http://localhost:8080`).

## Quick start

```bash
npm install

# Postgres (embedded local server on :5433, or point AISE_PG_* at Neon — see .env.example)
npm run db:pg          # keep this running in its own terminal
cp .env.example .env   # then edit secrets for your machine
npm run db:migrate
npm run seed

npm run pack:samples
npm run dev:api        # http://localhost:4000
npm run dev:web        # http://localhost:3000
npm run site           # http://localhost:8080  (hero home page)
```

Demo login after seed: `owner@demo.aisecurity` / `demo-password`

Upload a sample from `samples/zips/`, or open **Remediate** and analyze a folder.

## Monorepo map

| Path | Role |
| --- | --- |
| `site/` | Marketing home + six-stage hero (static) |
| `site-review/` | Design package, QA, and content hashes for `site/` |
| `apps/web` | Next.js SPECTRA console |
| `apps/api` | Fastify multi-tenant API (Postgres + RLS) |
| `apps/worker` | Job poller |
| `apps/shield-worker` | Deferred Cloudflare Shield + TC-SHIELD-001 |
| `apps/dotnet-observer` | ASP.NET traffic observer |
| `apps/dotnet-semantics` | Roslyn semantics extractor |
| `apps/ml-python` | Optional Python ML / C# CFG sidecar |
| `packages/*` | Shared schema, fix adapters, UI tokens, scan rules |
| `labs/*` | DotNetSecurityLab, AngularSecurityLab |
| `samples/*` | Deliberately vulnerable demos |
| `docs/architecture/` | Engine and upload architecture |

## Delivery modes

1. **Folder / ZIP upload** → download fixed project + changelog + diffs (originals untouched)  
2. **GitHub App** → one PR per finding (no auto-merge)

## Auth

Local JWT auth works out of the box. Set `OIDC_*` in `.env` for enterprise IdP; `/auth/sso/config` reports readiness.

## Tests (selected)

```bash
npm run typecheck
npm run test:scan
npm run test:remediation
npm run test:core
npm run test:api-client     # the API client: sends, collections, import and export, runs (apps/api)
npm run site:check          # marketing site bytes must match site-review/site-manifest.json
npm run lab:test            # .NET security lab
```

## Deploy on Render

Blueprint: [`render.yaml`](render.yaml) · step-by-step: [`docs/deploy/render.md`](docs/deploy/render.md)

| Service | URL (default) |
| --- | --- |
| Hero (marketing) | https://spectra-remediate-site.onrender.com |
| Frontend (console login) | https://spectra-remediate-web-fxmi.onrender.com |
| Backend (API) | https://spectra-api-ip1n.onrender.com |

Flow: **Hero → Open the console → Frontend login → Backend**.

**Manual (recommended):** follow [`docs/deploy/render-manual.md`](docs/deploy/render-manual.md).

Or Blueprint: Render → **Blueprints** → this repo → `render.yaml`, then set Neon `AISE_PG_*` on the API (passwords **without** quotes) and redeploy.

## Publishing notes

- Keep `.env` out of git (already in `.gitignore`). Copy from `.env.example` only.
- Live URLs are wired in `render.yaml` (`SPECTRA_APP_ORIGIN`, `NEXT_PUBLIC_*`, `CORS_ORIGIN`).
- After deliberate edits under `site/`, refresh the guard: `npm run site:check -- --update`.

## License

Copyright (c) 2026 AI Security / SPECTRA Remediate. All rights reserved.  
See [LICENSE](LICENSE). This is a private project, not an open-source release.
