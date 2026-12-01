# SPECTRA Remediate — Agent & Platform Threat Model

> Security boundary specification for untrusted repositories, LLM-assisted triage/explanations, deterministic code remediation, GitHub App integration, and verification runners.

---

## 1. Assets

| Asset | Sensitivity | Where Held | Protection |
|---|---|---|---|
| Tenant source code & uploads | Confidential | Ephemeral workspace / artifacts directory (`getArtifactsDir()`) | Scoped extraction via `safeExtract` / `safeExtractZip`, tenant workspace isolation, SHA-256 snapshot checks (`loadSnapshot`) |
| GitHub App private key, webhook secret, OAuth tokens | Critical | PostgreSQL (`spectra.github_app_config`, `spectra.github_user_connections`) or host env | AES-256-GCM sealed at rest via `seal()` / `open()` (`apps/api/src/services/secrets/box.ts`), installation tokens kept in memory only (`apps/api/src/services/github/fetch.ts`) |
| Tenant database rows & `audit_log` | High / Integrity | PostgreSQL (`spectra.*`) | Row-level security (`ENABLE` + `FORCE ROW LEVEL SECURITY`) under non-owner `aise_app` role (`0001_tenancy.sql`); append-only hash-chained `audit_log` |
| LLM API keys & Python gate sidecar token | High | Server environment (`loadAiConfig`) | Never returned in API responses; gate redacts code secrets before provider transport |
| Protected repository default branches (`main`) | Integrity | Customer GitHub repositories | Scoped PR branch regex (`^aise/fix/[A-Za-z0-9_-]{4,64}$`), explicit refusal of base branch writes, zero auto-merge code paths |
| API host filesystem, network & internal metadata endpoints | Critical | API / worker / verification host | Archive traversal/size limits, outbound target allowlisting per hop, container isolation (`shell: false`, no host env forwarding) |

---

## 2. Trust Boundaries & Data Flow

```mermaid
flowchart LR
  subgraph TB1["Untrusted Ingress"]
    Repo["ZIP / Tarball / GitHub Repo"]
    Webhook["GitHub Webhook"]
    HttpTarget["Target App / Probe URL"]
  end

  subgraph TB2["Boundary Gates (API / Worker)"]
    Extract["safeExtract / safeExtractZip + limits.ts"]
    Sig["verifySignature (HMAC-SHA256) + claimDelivery"]
    RLS["registerTenantScope + PG FORCE RLS (aise_app)"]
    Gate["gatedAi -> AiGateway -> Python Gate Sidecar"]
    Proof["ScopedFixEngine + runGuards + proveStatically"]
    SSRF["assertTargetAllowed + isInternalIpv4/v6 (per redirect hop)"]
    Box["containerRunner (no host env, no net on build/test)"]
  end

  subgraph TB3["Protected Cores & Egress"]
    PG[("PostgreSQL + Hash-Chained audit_log")]
    LLM["External / Local LLM Provider"]
    GH["GitHub PR (aise/fix/* only, human merge)"]
  end

  Repo --> Extract --> RLS --> PG
  Webhook --> Sig --> RLS
  RLS --> Gate -->|"Redacted + neutralised spans + canaries"| LLM
  LLM -->|"Canary + schema check (fail closed)"| Gate
  RLS --> Proof -->|"Human approval stage + PR perms"| GH
  HttpTarget --> SSRF
  RLS --> Box
```

### Trust Boundaries
1. **B1 — Untrusted Repository / Archive Ingress:** ZIP/tarball uploads and GitHub repository snapshots are treated as attacker-controlled.
2. **B2 — Unauthenticated Webhook Ingress:** `/webhooks/github` runs outside `tenantScope` (`noTenantScope: true`) and must establish authenticity via HMAC-SHA256 over raw unparsed request bytes before touching tenant state.
3. **B3 — Multi-Tenant Request & Database Boundary:** Every authenticated request resolves `tenantId` into a per-request PG transaction (`withTenant`) where PostgreSQL enforces RLS even against application SQL bugs.
4. **B4 — Untrusted Source → LLM Provider Boundary:** Source files, comments, and identifiers may contain indirect prompt injections or embedded credentials before reaching an LLM.
5. **B5 — Remediation Proposal → Repository Mutation Boundary:** Remediations cross from automated suggestion to repository diffs and GitHub pull requests.
6. **B6 — Runtime Probe / Container Verification Boundary:** Outbound HTTP probing and running untrusted projects locally could reach host/cloud metadata services or escape to the host OS.

---

## 3. Threats & Implemented Controls

| # | Threat | Attack Vector | Implemented Control(s) | Verified Code / Config |
|---:|---|---|---|---|
| **T1** | **Indirect prompt injection inside scanned code, comments, or commits** | Hostile directives in comments/strings telling an AI reviewer to suppress real vulnerabilities or falsify changelogs | When `ALG_QUARANTINE_GATE_ENABLED=true`, `gatedAi()` wraps the provider in `AiGateway`. Before calling the model, the Python sidecar scores spans (`likelihood.py`), neutralises spans `>= 0.6` (`neutralise.py`), replaces hostile spans `>= 0.9` with stubs and emits `ai.prompt-injection` findings (`raisePromptInjectionFindings`), attaches dual instruction/data canaries (`canary.py`), and enforces strict schema + canary checks on output (`validate.py`), failing closed to deterministic heuristics after `schemaRetries: 1`. | `apps/api/src/services/ai/gateway.ts`, `packages/ai-core/src/gateway/AiGateway.ts`, `apps/api/src/services/ai/gateCalls.ts`, `apps/ml-python/spectra_analysis/gate/{engine,likelihood,neutralise,canary,validate}.py`, `data/algorithms/quarantine-gate.yaml` |
| **T2** | **Secret exfiltration to external LLM providers** | Source files containing API keys or tokens sent in AI triage/changelog prompts, or echoed into DB/logs | Python gate `redact.py` strips secrets into `«SECRET:...»` placeholders before LLM invocation; placeholder maps stay in `AiGateway` memory only for the duration of one call and replies are **never un-redacted** before storage. `scrub()` removes key-like tokens from errors; `sidecarAllowed()` allows sidecar transport only over HTTPS or loopback; GitHub secrets are AES-256-GCM sealed at rest (`box.ts`); `toRawExchange()` masks configured secrets before traffic recording. | `apps/ml-python/spectra_analysis/gate/redact.py`, `packages/ai-core/src/gateway/AiGateway.ts`, `apps/api/src/services/secrets/box.ts`, `apps/api/src/services/apiClient/traffic.ts` |
| **T3** | **Unsafe AI-generated or overly broad code edits** | Model rewriting unrelated business logic, introducing syntax errors, or opening new vulnerabilities | Core code fixes are produced deterministically by `ScopedFixEngine` strategy adapters — not freeform LLM output. Every edit passes `runGuards()` (edit scope bounds, syntax/bracket checks, export preservation), requires explicit human stage approval (`analyze → approve → generate → deliver`), and must pass `proveStatically()` (XML/syntax well-formedness, detector clearance, full-repo SAST re-scan, config analyzer, and no-new-findings check). | `packages/fix-adapters/src/scoped/engine.ts`, `apps/api/src/services/remediation/fixProof.ts`, `apps/api/src/services/remediation/workflow.ts` |
| **T4** | **Unauthorized GitHub PR / branch abuse** | Writing directly to `main`, pushing traversal paths (`.git/...`), auto-merging unreviewed changes, or forging webhooks | `GitHubPrClient.open()` enforces `FIX_BRANCH = /^aise\/fix\/[A-Za-z0-9_-]{4,64}$/`, refuses `input.branch === baseBranch`, blocks unsafe paths via `safePath()`, requests least-privilege PR permissions (`contents: write`, `pull_requests: write`, `metadata: read`), deduplicates open per-file PRs (`openAutomaticPullRequests`), and exposes **zero auto-merge paths**. `/webhooks/github` verifies timing-safe HMAC-SHA256 over raw bytes (`verifySignature`, rejecting `sha1=`) and deduplicates deliveries (`claimDelivery`). | `apps/api/src/services/github/pr.ts`, `apps/api/src/services/remediate.ts`, `apps/api/src/routes/rawWebhooks.ts`, `apps/api/src/services/github/webhook.ts` |
| **T5** | **Cross-tenant data leakage** | IDOR / missing `WHERE tenant_id = ...` across projects, findings, SBOMs, audit logs, or pre-commit race conditions | `registerTenantScope()` binds every authenticated handler into `withTenant(user.tenantId, user.id)` and holds `reply.send()` until transaction `COMMIT` (`holdUntilCommitted`). PostgreSQL enforces `ENABLE` + `FORCE ROW LEVEL SECURITY` on tenant tables for non-owner role `aise_app` (`NOSUPERUSER NOBYPASSRLS`) using `spectra.current_tenant()`. All privileged actions append to hash-chained `audit_log`. | `apps/api/src/plugins/tenantScope.ts`, `apps/api/src/db/migrations/0001_tenancy.sql`, `apps/api/src/services/audit.ts` |
| **T6** | **Malicious archives (zip slip, symlink escape, zip bombs, oversized files)** | `../` traversal, symlink outside workspace, encrypted/unsupported entries, Windows device names, or multi-GB bomb expansion | `safeExtract` and `safeExtractZip` reject path escapes and deep nesting (`maxDepth: 64`) with `UnsafeArchiveError`, skip symlinks/special files/encrypted ZIP entries/case duplicates/control chars, pre-plan ZIP expansion against `maxTotalBytes`, `maxMembers`, and free disk (`DISK_MARGIN_BYTES`), and enforce `unpackDeadlineMs` + `analysisDeadlineMs`. | `apps/api/src/services/scan/safeExtract.ts`, `apps/api/src/services/scan/safeExtractZip.ts`, `apps/api/src/services/scan/limits.ts` |
| **T7** | **SSRF from probe / API client / verification requests** | Probing `169.254.169.254`, RFC1918 subnets, IPv6 ULA/mapped IPv4, HTTP redirects to internal hosts, or wildcards like `*.com` | `assertTargetAllowed()` + `normaliseHostEntry()` + `isInternalIpv4()` / `isInternalIpv6()` restrict requests to tenant-verified `authorized_hosts`, active project `appRuns`, or operator `SPECTRA_AUTHORIZED_HOSTS`, reject internal IP literals and public-suffix wildcards, isolate other tenants' local app runs via `blockedOrigins`, and re-validate every redirect hop in `send.ts`. | `apps/api/src/services/apiClient/targets.ts`, `apps/api/src/services/apiClient/send.ts` |
| **T8** | **Host / container escape during local runtime verification** | Malicious project build/test scripts reading host env tokens, opening outbound reverse shells, or filling host PIDs/RAM | `containerRunner.ts` executes Docker/Podman via `spawn(..., { shell: false, env: engineEnvironment() })` stripping host app secrets, mounts only a disposable temp copy, disables networking during build/test, drops Linux capabilities, applies CPU/memory/PID/timeout caps, binds runtime ports only on `127.0.0.1`, and removes containers after run. | `apps/api/src/verification/containerRunner.ts` |

---

## 4. Residual Risks & Operational Assumptions

1. **`ALG_QUARANTINE_GATE_ENABLED` defaults to off (`algorithmEnabled` requires `'true'`):** When the flag is off, `gatedAi()` returns `undefined` and LLM triage/explanation calls bypass the Python quarantine gate (`apps/api/src/services/algorithms/settings.ts`). Deployments using LLM features must explicitly enable `ALG_QUARANTINE_GATE_ENABLED=true` and run the Python sidecar (`apps/ml-python`).
2. **Container checks are optional without Docker/Podman:** When no container engine is installed or running (for example, managed PaaS workers without container-in-container privileges), `containerRunner.ts` reports verification checks as `not_run` rather than failing scans; security proof falls back to `proveStatically()` and isolated unit suites.
3. **`AISE_SECRET_KEY` fallback to `JWT_SECRET`:** `secretKey()` in `apps/api/src/services/secrets/box.ts` derives its AES-256-GCM key from `JWT_SECRET` if `AISE_SECRET_KEY` is unset. Rotating `JWT_SECRET` in that configuration invalidates sealed GitHub App credentials unless `AISE_SECRET_KEY` is provisioned independently.
4. **Loopback sharing on single-host app runs:** When live app verification runs directly on the API host (such as Windows IIS Express runs), loopback isolation depends on `blockedOrigins` checks in `targets.ts` rather than separate network namespaces.

---

## 5. Verification Commands (Local Proof)

Run from `apps/api` (with Node 20+ and embedded Postgres harness `./test/setup.ts`):

```bash
# Archive traversal / zip-bomb / upload limits (T6)
node --import tsx --import ./test/setup.ts --test test/sandbox.test.ts test/uploads.test.ts

# Row-level security & cross-tenant isolation + hash-chained audit log (T5)
node --import tsx --import ./test/setup.ts --test test/tenancy.test.ts test/audit-chain.test.ts

# Prompt injection & secret-redaction gate end-to-end (T1, T2)
node --import tsx --import ./test/setup.ts --test test/alg-quarantine-gate.test.ts

# Deterministic fix proof, webhook signature/dedup, and PR branch/no-dup protections (T3, T4)
node --import tsx --import ./test/setup.ts --test test/fix-proof.test.ts test/webhook-flow.test.ts test/auto-pull-requests.test.ts test/github.test.ts

# SSRF target guard & container runner args (T7, T8)
node --import tsx --import ./test/setup.ts --test test/api-client-traffic-guard.test.ts test/container-runner.test.ts
```
