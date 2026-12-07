# SPECTRA Remediate

**Finds security bugs in code, writes the fix, checks the fix by scanning again, and opens a pull request for a person to merge.**

[![CI](https://github.com/Jayesh049/spectra-remediate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Jayesh049/spectra-remediate/actions/workflows/ci.yml)

[▶ 2-minute demo video](https://youtu.be/y8e8Ws2NfEU) · [Live demo](https://spectra-remediate-site.onrender.com) · [A pull request it opened](https://github.com/Jayesh049/spectra-demo/pull/1) · [Evidence for each claim](docs/evidence.md) · [Threat model](docs/security/agent-threat-model.md) · [Console how-to](docs/ops/console-operator-guide.md) · [Sample apps](samples/README.md) · [All docs](docs/README.md)

[![Watch the 2-minute demo: SPECTRA finds 4 security bugs, writes and checks the fixes, and opens a pull request that a person merges](docs/assets/demo-video-thumbnail.jpg)](https://youtu.be/y8e8Ws2NfEU)

![SPECTRA's Remediate screen: a NoSQL injection in server.js, the fix next to the original code, and why the fix is safer](docs/assets/remediate-before-after.png)

## What it does

Scanners are good at finding security bugs and leave the fixing to people, so findings pile up. SPECTRA does the fixing and keeps a person in charge:

1. **Detect.** Scans an uploaded folder or ZIP, or a GitHub repository through its GitHub App. Rules cover JavaScript/TypeScript, Python, Java/Kotlin, C#/.NET, PHP, Go and Ruby, and code that calls LLMs and AI agents.
2. **Explain.** Each finding says in plain words what is wrong and how it could be attacked.
3. **Fix.** Writes a small fix for each finding it has a safe fix for. When it has none, the finding stays open: it does not guess.
4. **Verify.** Scans the changed code again and checks it is still well-formed. A fix that does not hold is rejected, and so is a "fix" that only adds a comment.
5. **Deliver.** After a person approves, it opens a pull request or hands back a fixed copy with a change-log. It never merges; a person does.

## Proof in 60 seconds

| # | Claim | Look here | Checked by |
| --- | --- | --- | --- |
| 1 | It opens real pull requests on GitHub | [spectra-demo#1](https://github.com/Jayesh049/spectra-demo/pull/1): 4 findings fixed in 2 files; the repository's CI passed and a person merged it | SPECTRA's webhook recorded the merge, and that nobody edited the fix |
| 2 | Its fixes are measured, not assumed | [Fix-acceptance funnel](benchmarks/out/fix-accuracy.md): 21 of 21 labelled bugs found, 12 of 14 fixes verified by a re-scan, 14 of 14 fake fixes rejected, 36 of 36 .NET lab tests pass | `npm run bench:fix-accuracy` |
| 3 | Coverage of the MITRE CWE Top 25 (2025) | [Coverage table](#cwe-top-25-2025-coverage), generated from the rule catalogue | [`catalogue.test.ts`](apps/api/test/catalogue.test.ts) |
| 4 | Rules for LLM and AI-agent code | [Four rules](apps/api/src/services/scan/rules/aiSecurity.ts): prompt injection, unsafe use of model output, over-powered agent tools, unpinned MCP servers | [`ai-security-rules.test.ts`](apps/api/test/ai-security-rules.test.ts) |
| 5 | A threat model of SPECTRA itself | [Threat model](docs/security/agent-threat-model.md): 8 threats, the code that stops each one, and the risks that remain | Commands in its section 5 |
| 6 | SBOM export (CycloneDX 1.5) | `GET /security/projects/:id/sbom` and download buttons in the console | [`sbom-export.test.ts`](apps/api/test/sbom-export.test.ts) |
| 7 | Machine time from detection to pull request | [Benchmark](benchmarks/out/time-to-fix.md): 0.19 s median on a local run, not counting CI or human review; the console also tracks this time on real pull requests | `npm run bench:time-to-fix` |
| 8 | SOC 2 / ISO 27001 evidence mapping | [Mapping](docs/compliance/soc2-iso27001-mapping.md) and `GET /audit/compliance-summary` with live counts (an evidence map, not a certification) | [`compliance-summary.test.ts`](apps/api/test/compliance-summary.test.ts) |

The [evidence page](docs/evidence.md) gives the detail for each row: what was built, where the code is, how it is tested, and what it does not do yet.

## How it works

```mermaid
flowchart LR
  IN["Code<br/>folder, ZIP or GitHub App"] --> SCAN["Scan<br/>rules and analyzers"]
  SCAN --> FIX["Fix<br/>one small change per finding"]
  FIX --> PROVE{"Verify<br/>re-scan and checks"}
  PROVE -- "does not hold" --> OPEN["Finding stays open"]
  PROVE -- "holds" --> REVIEW{"A person<br/>approves?"}
  REVIEW -- "yes" --> OUT["Pull request<br/>or fixed copy"]
  OUT --> MERGE["A person merges<br/>and the webhook records it"]
```

| Part | Built with | Where |
| --- | --- | --- |
| Console | Next.js, React | [`apps/web`](apps/web) |
| API, scanner and fix engine | Fastify, TypeScript | [`apps/api`](apps/api) |
| Gate for model calls, ML triage | Python | [`apps/ml-python`](apps/ml-python) |
| Data | PostgreSQL: row-level security per tenant, hash-chained audit log | [`apps/api/src/db/migrations`](apps/api/src/db/migrations) |
| GitHub | GitHub App: reads repositories, opens pull requests, never merges | [`apps/api/src/services/github`](apps/api/src/services/github) |
| Hosting | Render (site, console, API) and Neon (Postgres) | [`render.yaml`](render.yaml) |

## Try it

- **Live demo:** open the [site](https://spectra-remediate-site.onrender.com) and choose **Open the console**. It runs on Render's free tier, so the first page can take up to a minute to wake up.
- **Demo sign-in:** `owner@demo.aisecurity`, with the seeded demo password shown under [Run it locally](#run-it-locally).
- **A real pull request:** [Jayesh049/spectra-demo#1](https://github.com/Jayesh049/spectra-demo/pull/1) is a fix SPECTRA opened through its GitHub App on a deliberately vulnerable demo repository: 4 findings (2 critical NoSQL injections, CWE-943; 2 XSS, CWE-79) fixed in 2 files, with a security change-log in the pull request. The repository's tests and its security-regression job passed on it, and a person merged it.

## Delivery modes

1. **Folder or ZIP upload:** download the fixed project with a change-log and diffs. The original files are never changed.
2. **GitHub App:** a pull request for one finding, or one for a whole approved session; never merged automatically. A push to the default branch can also start a scan that opens one pull request per file with fixable findings.

## Run it locally

Requirements: Node 20 or later, Python 3.10 or later (for the optional ML sidecar), and the .NET 10 SDK (only for the .NET lab).

```bash
npm ci

# Postgres (embedded local server on :5433, or point AISE_PG_* at Neon — see .env.example)
npm run db:pg          # keep this running in its own terminal
cp .env.example .env   # then edit secrets for your machine
npm run db:migrate
npm run seed

npm run pack:samples
npm run build:packages   # build shared packages once, before starting the API
npm run dev:api        # http://localhost:4000
npm run dev:web        # http://localhost:3000
npm run site           # http://localhost:8080  (hero home page)
```

Demo login after seed: `owner@demo.aisecurity` / `demo-password`

Upload a sample from `samples/zips/`, or open **Remediate** and analyze a folder.

| Surface | Path | Local URL |
| --- | --- | --- |
| Marketing site | `site/` | http://localhost:8080 |
| Console | `apps/web` | http://localhost:3000 |
| API | `apps/api` | http://localhost:4000 |

The site's **Open the console** button goes to `http://localhost:3000/login?next=/remediate` (set in [`site/config.js`](site/config.js)); the console links back with `NEXT_PUBLIC_MARKETING_URL`.

## Repository map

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
| `benchmarks/` | Fix-acceptance evaluation funnel (`fix-accuracy`) and time-to-fix (`time-to-fix`); results in `benchmarks/out/` |
| `e2e/` | Browser end-to-end checks |
| `scripts/` | Dev database, sample packing, CWE coverage generator |
| `docs/` | [Documentation index](docs/README.md), including the [evidence page](docs/evidence.md) |
| `.github/workflows/ci.yml` | CI: type checks, tests and the benchmark on every push and pull request |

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
- **Machine time from detection to pull request (`npm run bench:time-to-fix`, 5 consecutive runs of `samples/vulnerable-mern` through local API + fake GitHub, `benchmarks/out/time-to-fix.json`):**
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

Keep `.env` out of git (it is in `.gitignore`); copy from `.env.example`. After deliberate edits under `site/`, refresh the content guard with `npm run site:check -- --update`.

## Security

How to report a vulnerability: [SECURITY.md](SECURITY.md). How SPECTRA defends itself: the [threat model](docs/security/agent-threat-model.md).

## Author

Built by Jayesh ([Jayesh049 on GitHub](https://github.com/Jayesh049)).

## License

Copyright (c) 2026 AI Security / SPECTRA Remediate. All rights reserved. See [LICENSE](LICENSE).
You are welcome to read the code. It is not open source: no licence is granted to copy, modify or redistribute it.
