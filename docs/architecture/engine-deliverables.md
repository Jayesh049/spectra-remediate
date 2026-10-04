# SPECTRA engine deliverables (A–J)

Produced from executed results on 2026-09-29. Vocabulary: WORKING / RESOLVED / VERIFIED only after a command ran; MANUAL VERIFICATION REQUIRED when automation cannot decide.

## A. Repository assessment (Phase 0 / Checkpoint 1)

The engine is an extension of `scan_findings`, not a replacement. Legacy `findings` / Upload / Downloads are untouched.

- `artifacts/` was already absent (disk clear approved earlier).
- `npm run typecheck` — pass (api, worker, web).
- `npm run test:scan -w @aisecurity/api` — **260/260 pass** (Phase 0 baseline was 243/258, all failures `NO_SPACE`).
- `npm run test:remediation` — **78/78 pass** (Phase 0 baseline 54/65, same `NO_SPACE` failures).

## B. Gap analysis (what Phase 0 marked missing, now present)

| Gap | Status after execution |
| --- | --- |
| Pluggable analyzer stage | WORKING — `AnalyzerRegistry` hooked in `pipeline.ts` |
| .NET controllers/routes/auth/DI/middleware/sinks | WORKING — Roslyn extractor + TS fallback |
| Traffic capture / endpoint discovery | WORKING — Node reverse proxy + ASP.NET observer (HTTP). HTTPS listen: MANUAL VERIFICATION REQUIRED |
| SQLi runtime confirmation | WORKING — `confirmSafely` on allow-listed hosts |
| Authorization / IDOR / API over-posting | WORKING — analyzers + lab twins |
| web.config XML (not only patterns) | WORKING — `DotNetConfigAnalyzer` |
| TFM EOL + honest OSV freshness | WORKING — `DependencyAnalyzer`; live check only with `SPECTRA_OSV_REFRESHED=1` |
| SqlCommand/Dapper remediations + classification | WORKING |
| Build/test/re-scan/regression verification | WORKING — `verifyDotnetFix` |
| Live SSE dashboard + finding detail | IMPLEMENTED and covered by `finding-detail.test.ts` / traffic SSE tests. Browser walkthrough of `/live`: MANUAL VERIFICATION REQUIRED |
| Worker job dispatch / GitHub PR creation | Out of scope (unchanged) |

## C. .NET security matrix

Each class: detection, evidence, confidence, verification, root cause, impact, remediation, post-fix.

| Weakness | Detection | Evidence | ConfirmSafely | Remediation | Post-fix |
| --- | --- | --- | --- | --- | --- |
| SQL injection | WORKING (lab Vulnerable 5 sinks, Secure 0) | construction + taint | WORKING on GET probes; ORDER BY / EXEC left unconfirmed | SAFE_TO_AUTOFIX (EF/ADO/Dapper); MANUAL for ORDER BY | WORKING — CP5 criterion 7–11 passed |
| XSS | WORKING (Comments Content + Razor) | static | not probed in this slice | existing XSS strategies | lab Secure encodes preview |
| Authentication | PARTIAL — JWT owned by JwtAnalyzer; cookie/hash rules reused | static | not probed | proposal-only for config | Secure cookie auth exercised in lab tests |
| Authorization | WORKING (mutating actions without `[Authorize]`) | static | not probed | architecture finding | Secure Orders/Files `[Authorize]` |
| IDOR/BOLA | WORKING (id route without ownership) | static | lab GET `/api/orders/2` | architecture finding | Secure scopes to `OwnerId` |
| SSRF | WORKING | static | lab loopback GET | not auto-applied | Secure allow-list, no fetch |
| File upload | WORKING (client file name) | static | lab multipart | not auto-applied | Secure generated name + `[Authorize]` |
| Path traversal | WORKING | static | lab download path | not auto-applied | Secure `GetFullPath` prefix check |
| CSRF | WORKING (`IgnoreAntiforgeryToken`) | static | not probed | not auto-applied | Secure `ValidateAntiForgeryToken` |
| JWT | WORKING (`TokenValidationParameters` off) | static | not probed | not auto-applied | Secure validates signature/lifetime |
| CORS | WORKING (`AllowAnyOrigin` / `AddDefaultPolicy`) | static | not probed | never auto-applied | Secure named origins |
| API security | WORKING (entity over-posting) | static | lab POST ownerId | DTO on Secure | Secure `OrderDraft` |
| Security headers | WORKING (missing `UseHsts`) | static | not probed | never auto-applied | Secure `UseHsts` outside Development |
| Configuration | WORKING (web.config + appsettings JSON) | configuration origin | n/a | never auto-applied | Secure high-severity quiet |
| Dependencies | WORKING (OSV snapshot + TFM EOL) | freshness labelled | n/a | version bump, compat risk | snapshot date only unless refresh ran |
| Angular | WORKING (trust-bypass, maps, guards, unsafe URL, env secret) | static | n/a | existing Angular strategies | AngularSecurityLab Secure quiet on those rules |

## D. web.config / IIS matrix

`DotNetConfigAnalyzer` parses XML (`web.config`, `applicationHost.config`) and JSON (`appsettings*.json`). Origin is `CONFIGURATION`. Settings covered in the analyzer: compilation debug, customErrors, connection strings / secrets, cookies, forms auth, machineKey, CORS, request limits, handlers, directory browsing, trace, serialization. IIS-style files are accepted when present. Configuration proposals are never auto-applied. Lab: Vulnerable `compilation.debug` labelled TP; Secure has no high-severity config hits (`analyzers-wave.test.ts`).

## E. Real-time architecture

See [realtime-engine.md](./realtime-engine.md). Stages: observe → normalize → context → detect → evidence → confidence → verify (optional, allow-listed) → risk → remediate → revalidate → state. Traffic is self-written Node `http`/`https` plus `Spectra.Observer`. Nothing writes customer `src/`.

## F. Implemented modules (paths)

- `apps/api/src/security-core/` — models, pipeline, state machine, origin, evidence, confidence, risk, explain
- `apps/api/src/analyzers/` — `IWeaknessAnalyzer`, registry, 16 analyzers, enrich, .NET semantics adapter + correlation
- `apps/api/src/traffic/` — proxy, normalizer, redaction, exposure map, SSE, event store
- `apps/api/src/verification/dotnetBuildVerify.ts`
- `apps/api/src/db/migrations/0006_security_core.sql` … `0009_remediation_class.sql`
- `apps/dotnet-observer/Spectra.Observer`
- `apps/dotnet-semantics` (Roslyn)
- `labs/DotNetSecurityLab`, `labs/AngularSecurityLab`, `labs/labels.json`
- `apps/web/src/app/live/`, `apps/web/src/app/security/findings/[id]/`
- `benchmarks/dotnet-lab-score.mjs`

## G. Tests with actual results

| Command | Result |
| --- | --- |
| `npm run typecheck` | pass |
| `npm run test:scan -w @aisecurity/api` | 260 pass / 0 fail |
| `npm run test:remediation` | 78 pass / 0 fail |
| `npm run test:core -w @aisecurity/api` | 125 pass / 0 fail |
| `npm run test:slice -w @aisecurity/api` | 15 pass / 0 fail (CP5 criteria 1–11) |
| `dotnet test labs/DotNetSecurityLab/DotNetSecurityLab.slnx` | 36 pass / 0 fail |
| `dotnet test apps/dotnet-observer/Spectra.Observer.Tests` | 34 pass / 0 fail |
| `dotnet test apps/dotnet-semantics/Spectra.Semantics.Tests` | 10 pass / 0 fail |
| `npm run bench:dotnet-lab` | Node scan then Python score: TP 14 FP 0 FN 0 TN 4, accuracy 100%. Python C# CFG: 16 files, 60 functions, 0 failed, 196 ms (`apps/ml-python` tree-sitter). |
| `python benchmarks/test_dotnet_lab_score.py` | 5/5 pass (label paths, hit logic, shared `scoring.py` on a C# line) |

## H. Dashboard walkthrough

- `/live` — counters + SSE feed (`GET /live/stream`, `GET /live/summary`). API SSE delivery WORKING (`traffic.test.ts`). Visual layout in a browser: MANUAL VERIFICATION REQUIRED.
- `/security/findings/[id]` — WHERE / WHY / WHAT CAN HAPPEN / HOW DETECTED / evidence / root cause / fix / verification. Payload tests WORKING (`finding-detail.test.ts`). Click-through in a browser: MANUAL VERIFICATION REQUIRED.

## I. Before / after examples

- Vulnerable `ProductsController` EF `FromSqlRaw` concatenation → `FromSqlInterpolated` (SAFE_TO_AUTOFIX, LOW). CP5 applied the fix in a temp copy only; source tree hashes unchanged; finding no longer reported at line 27; functional tests improved 26→28 passing; status `resolved`.
- Vulnerable `OrdersController.Create(Order)` over-posts `OwnerId`; Secure binds `OrderDraft` and sets owner from the session.
- Vulnerable comments preview concatenates HTML; Secure HTML-encodes. Lab `Xss_preview_encodes_or_reflects` passed on both twins.
- CORS: Vulnerable `AddDefaultPolicy(AllowAnyOrigin)`; Secure `WithOrigins("https://app.example.test")`.

## J. Remaining work

- Not implemented (out of scope unless asked): real GitHub PR creation, worker job dispatch, ClickHouse/OpenTelemetry, production Docker.
- MANUAL VERIFICATION REQUIRED: HTTPS proxy listen with a dev certificate; stored-procedure SQLi against SQL Server (lab module returns 501); live dashboard and finding-detail **browser** walkthrough; claiming “checked against current intelligence” until `npm run osv:refresh` is run in that session.
- Partial: AuthenticationAnalyzer reuses cookie/hash rules; JWT validation-disabled is JwtAnalyzer. Verification accuracy in the lab scorer is filled only when `SPECTRA_LAB_TEST_LOG` is provided.
- Implemented and tested: Phases 1–15 as listed above. CP5–CP10 analyzer/lab/slice/core suites have executed and passed.
