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
| `docs/security/agent-threat-model.md` | Agent, LLM gate, fix-proof, PR, RLS, and sandbox threat model |
| `docs/compliance/soc2-iso27001-mapping.md` | SOC 2 & ISO/IEC 27001:2022 evidence mapping (not certified/audited) |
| `benchmarks/` | Fix-acceptance evaluation funnel (`fix-accuracy`) and time-to-fix (`time-to-fix`) |

## Delivery modes

1. **Folder / ZIP upload** → download fixed project + changelog + diffs (originals untouched)  
2. **GitHub App** → one PR per finding (no auto-merge)

## CWE Top 25 (2025) coverage

Source: [MITRE 2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html) (checked `2026-12-01`).  
Reproduce this table directly from `buildCatalogue()` via:

```bash
node --import tsx scripts/cwe-coverage.mjs
```

| Rank | CWE | Weakness | Status | Evidence / Notes |
|---:|---|---|---|---|
| 1 | CWE-79 | Cross-site scripting | Covered | 16 code/template/SQL rule(s); stacks: C# / .NET, Go, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby |
| 2 | CWE-89 | SQL injection | Covered | 9 code/template/SQL rule(s); stacks: C# / .NET, Go, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby, SQL |
| 3 | CWE-352 | Cross-site request forgery | Partly covered | 1 code/template/SQL rule(s); stacks: C# / .NET, Java / Kotlin, Python; planned gaps: JavaScript / TypeScript (wave 5), PHP (wave 3), Go (wave 3), Ruby (wave 3) |
| 4 | CWE-862 | Missing authorization | Handled elsewhere | Who may do what is decided at run time: Phase 2 maps which routes reach which data, Phase 3 watches real requests. |
| 5 | CWE-787 | Out-of-bounds write | N/A (managed memory) | A memory-safety bug: JavaScript, Python, Java, Kotlin, C#, PHP, Go and Ruby manage memory themselves. |
| 6 | CWE-22 | Path traversal | Covered | 10 code/template/SQL rule(s); stacks: C# / .NET, Go, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby |
| 7 | CWE-416 | Use after free | N/A (managed memory) | A memory-safety bug: JavaScript, Python, Java, Kotlin, C#, PHP, Go and Ruby manage memory themselves. |
| 8 | CWE-125 | Out-of-bounds read | N/A (managed memory) | A memory-safety bug: JavaScript, Python, Java, Kotlin, C#, PHP, Go and Ruby manage memory themselves. |
| 9 | CWE-78 | OS command injection | Covered | 7 code/template/SQL rule(s); stacks: C# / .NET, Go, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby |
| 10 | CWE-94 | Code injection | Partly covered | 11 code/template/SQL rule(s); stacks: C# / .NET, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby; planned gaps: PHP (wave 3), Go (wave 3), Ruby (wave 3) |
| 11 | CWE-120 | Classic buffer overflow | N/A (managed memory) | A memory-safety bug: JavaScript, Python, Java, Kotlin, C#, PHP, Go and Ruby manage memory themselves. |
| 12 | CWE-434 | Unrestricted file upload | Partly covered | 1 code/template/SQL rule(s); stacks: C# / .NET, Java / Kotlin, JavaScript / TypeScript, Python; planned gaps: PHP (wave 3), Go (wave 3), Ruby (wave 3) |
| 13 | CWE-476 | NULL pointer dereference | Handled elsewhere | In these languages it is a crash (NullReferenceException, TypeError), found by tests rather than a security rule. |
| 14 | CWE-121 | Stack-based buffer overflow | N/A (managed memory) | A memory-safety bug: JavaScript, Python, Java, Kotlin, C#, PHP, Go and Ruby manage memory themselves. |
| 15 | CWE-502 | Deserialization of untrusted data | Partly covered | 7 code/template/SQL rule(s); stacks: C# / .NET, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby; planned gaps: Go (wave 3) |
| 16 | CWE-122 | Heap-based buffer overflow | N/A (managed memory) | A memory-safety bug: JavaScript, Python, Java, Kotlin, C#, PHP, Go and Ruby manage memory themselves. |
| 17 | CWE-863 | Incorrect authorization | Handled elsewhere | Who may do what is decided at run time: Phase 2 maps which routes reach which data, Phase 3 watches real requests. |
| 18 | CWE-20 | Improper input validation | Handled elsewhere | Too general to report on its own: each injection rule reports the specific place missing validation leads to. |
| 19 | CWE-284 | Improper access control | Handled elsewhere | Who may do what is decided at run time: Phase 2 maps which routes reach which data, Phase 3 watches real requests. |
| 20 | CWE-200 | Exposure of sensitive information | Partly covered | 2 code/template/SQL rule(s); stacks: C# / .NET, Java / Kotlin, JavaScript / TypeScript, Python; planned gaps: PHP (wave 3), Go (wave 3), Ruby (wave 3) |
| 21 | CWE-306 | Missing authentication for critical function | Handled elsewhere | Who may do what is decided at run time: Phase 2 maps which routes reach which data, Phase 3 watches real requests. |
| 22 | CWE-918 | Server-side request forgery | Covered | 7 code/template/SQL rule(s); stacks: C# / .NET, Go, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby |
| 23 | CWE-77 | Command injection | Covered | 7 code/template/SQL rule(s); stacks: C# / .NET, Go, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby |
| 24 | CWE-639 | Authorization bypass through user-controlled key | Handled elsewhere | Who may do what is decided at run time: Phase 2 maps which routes reach which data, Phase 3 watches real requests. |
| 25 | CWE-770 | Allocation of resources without limits or throttling | Handled elsewhere | Rate limiting and quota throttling depend on runtime gateway policy; algorithmic ReDoS consumption is covered under CWE-1333/400 and uploads enforce byte/member limits. |

### NoSQL and `$where` mapping

- **NoSQL operator injection (`CWE-943`):** Class-level weakness *Improper Neutralization of Special Elements in Data Query Logic* ([MITRE CWE-943](https://cwe.mitre.org/data/definitions/943.html), checked `2026-12-01`). `CWE-943` is **not** in the CWE Top 25 (2025) — its SQL-specific child `CWE-89` holds Rank #2 — so SPECTRA keeps NoSQL findings mapped to `CWE-943` rather than inflating `CWE-89` coverage.
- **MongoDB `$where` JavaScript execution (`CWE-94` / `CWE-943`):** Passing request data into MongoDB `$where` evaluates JavaScript on the database server, which relates directly to **CWE-94** (*Code Injection*, Rank #10 in CWE Top 25 (2025); [MITRE CWE-94](https://cwe.mitre.org/data/definitions/94.html), checked `2026-12-01`).

## Evaluation & Benchmarks

Reproducible evaluation scripts write reports under `benchmarks/out/`:

- **Fix-acceptance evaluation funnel (`npm run bench:fix-accuracy`, checked against `benchmarks/out/fix-accuracy.json`):**
  - Search alias resolution: **43 / 43 (100.0%)**
  - Labelled findings detected: **21 / 21 (100.0%, 0 FPs on `fullyLabelled` files)**
  - Deterministic adapter scope: **14 applicable / 7 no adapter** (7 Python rules stay open rather than guessing)
  - Static proof (`proveStatically`) passed: **12 / 14 (85.7%)**; 2 `queries.js` SQL cases honestly refused because Postgres vs. MySQL dialect cannot be inferred safely
  - Real runtime suites: **`node --check` 5 / 5**, **`vulnerable-mern` Express/NoSQL suite 5 / 5** (3 functional + 2 NoSQL attack checks on SPECTRA-fixed `server.js`), **`DotNetSecurityLab` xUnit suite 36 / 36** (`dotnet test /p:NuGetAudit=false`)
  - Sham comment-only fix rejection: **14 / 14 rejected (0 accepted)**
- **Measured time-to-fix (`npm run bench:time-to-fix`, 5 consecutive runs of `samples/vulnerable-mern` through local API + fake GitHub, `benchmarks/out/time-to-fix.json`):**
  - End-to-end detect-to-PR open: **193.35 ms median (0.193 s)** / **815 ms p90 (0.815 s)** (`4 detected / 4 fixed`, `2/2` files passed `proveStatically`)
  - Industry context (checked `2026-12-01`): GitHub reports **90 min** median manual remediation for inline CodeQL PR alerts vs. **28 min** with Copilot Autofix ([GitHub Blog](https://github.blog/news-insights/product-news/secure-code-more-than-three-times-faster-with-copilot-autofix/)), while platform-wide critical backlogs average **26 days** ([GitHub Octoverse 2025](https://github.blog/news-insights/octoverse/octoverse-a-new-developer-joins-github-every-second-as-ai-leads-typescript-to-1/)). Local timing measures detect-to-PR-open only and excludes remote network round-trips, CI wait time, and human merge review.

## SBOM & Compliance Evidence

- **CycloneDX 1.5 SBOM export:** `GET /security/scans/:id/sbom` and `GET /security/projects/:id/sbom` export `application/vnd.cyclonedx+json` bills of materials with unique `bom-ref`s, linked `vulnerabilities[*]` (`id`, `ratings`, integer `cwes`, `affects[*].ref`), and finding triage `analysis` states; download buttons appear on `/security` and `/downloads`.
- **SOC 2 & ISO/IEC 27001:2022 evidence mapping:** [`docs/compliance/soc2-iso27001-mapping.md`](docs/compliance/soc2-iso27001-mapping.md) and `GET /audit/compliance-summary` (`audit.read`) map live tenant evidence counts and `audit_verify()` integrity checks to `CC6.1`–`CC8.1` and `A.5.15`–`A.8.32` (*evidence mapping for review; SPECTRA is not certified or audited*).

## Auth

Local JWT auth works out of the box. Set `OIDC_*` in `.env` for enterprise IdP; `/auth/sso/config` reports readiness.

## Tests (selected)

```bash
npm run typecheck
npm run test:scan
npm run test:remediation
npm run test:core
npm run test:api-client     # the API client: sends, collections, import and export, runs (apps/api)
npm run bench:fix-accuracy  # fix-acceptance evaluation funnel + real test suites
npm run bench:time-to-fix   # 5-iteration detect-to-PR-open latency benchmark
npm run site:check          # marketing site bytes must match site-review/site-manifest.json
dotnet test labs/DotNetSecurityLab/DotNetSecurityLab.slnx /p:NuGetAudit=false --nologo  # 36/36 xUnit tests
```

## See it work

[Jayesh049/spectra-demo#1](https://github.com/Jayesh049/spectra-demo/pull/1) is a fix pull request SPECTRA opened through its GitHub App on a deliberately vulnerable demo repository: 4 findings (2 critical NoSQL injections, CWE-943; 2 XSS, CWE-79) fixed in 2 files, with the security change-log in the pull request. The repository's tests and its strict security-regression job pass on it. SPECTRA never merges; a person does.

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
