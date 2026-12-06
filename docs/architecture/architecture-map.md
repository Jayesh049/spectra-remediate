# SPECTRA Remediate — architecture map

Living overlay of how the Built consoles talk to the control plane. Complements [agent-threat-model.md](../security/agent-threat-model.md). Phases **0–8** are Built (waivers); this map does not invent `partnerExitClaim`.

**Updated:** 2026-12-06 (overnight wave 38)

## Four processes

| Process | Entry | Port (dev) | Trust zone |
|---|---|---|---|
| **Console** | Next.js `apps/web` | `:3000` | Browser → JWT cookie/header only; no DB |
| **API** | Fastify `apps/api` (`buildApp` in `src/app.ts`) | `:4000` | JWT + `registerTenantScope` → Postgres RLS (`aise_app`) |
| **Worker (in-process)** | `claim_job()` via `services/scan/jobRunner.ts` (+ fix/sandbox paths) | same API process (local) | Same RLS transaction model; sandbox via `SandboxDriver` |
| **ML sidecar** | FastAPI `apps/ml-python` `/v1/*` | `:5000` (typical) | Bearer `AI_PYTHON_TOKEN`; redaction/gate before LLM egress |

Dashed / diligence: **ClickHouse** (live pulse soak), **live OCI sandbox**, **live IdP**, **WORM tips** — eng stubs exist; partner fill stays open.

## Request flow (happy path)

```mermaid
flowchart TB
  Browser["Browser / Cursor MCP"]
  Next["Next.js console :3000"]
  API["Fastify API :4000"]
  PG[("Postgres FORCE RLS")]
  ML["ml-python /v1/*"]
  LLM["LLM provider"]
  GH["GitHub / webhooks"]
  CH["ClickHouse optional"]

  Browser --> Next
  Browser --> API
  Next --> API
  API -->|"withTenant + spectra.current_tenant()"| PG
  API -->|"AiGateway + token"| ML
  ML -->|"redact / canary"| LLM
  GH -->|"HMAC raw bytes noTenantScope"| API
  API -.->|"telemetry store"| CH
```

## Route register order (`app.ts`)

1. CORS / JWT / multipart  
2. `decorateAuth` · `registerTenantScope` · `registerAuth`  
3. Core: `routes` · github · remediation · security  
4. Raw webhooks (`noTenantScope` + HMAC)  
5. traffic · apiClient · algorithms · **platform** · ingest · runners  

Platform surfaces (`/platform/*`) back console phases 3–8: edgemap, pulse, constellate, agent, response, enterprise, exit, phase-gates.

## Boundary crossings (label every hop)

| Crossing | Mechanism | Notes |
|---|---|---|
| Browser → API | JWT (`sid` / user claims) | Auth plugin; tenant from session |
| API → Postgres | `withTenant` + FORCE RLS | Even buggy SQL cannot skip tenant |
| Webhook → API | HMAC over raw body | `rawWebhooks.ts`; `noTenantScope` until claim |
| Ingest / runners | Token / runner auth | `noTenantScope` then bind tenant from key |
| API → ML | `AI_PYTHON_TOKEN` | Gate prepare/validate/score/reach/train |
| ML → LLM | AiGateway scrub + canaries | Fail closed on schema/canary miss |
| Fix → sandbox | `SandboxDriver` (fake / OCI) | Fake default in tests/e2e |
| Response apply | SEAL ledger + kill-switch | Stub providers until partner dry-run |
| SCIM / SSO | Domain-bound; mock OIDC local | Live IdP soak diligence-recommended |

## Job kinds (`claim_job`)

Postgres function `spectra.claim_job()` (migration `0004_jobs.sql`) returns `id, tenant_id, type, payload_json`. Local runner pulls types such as scan / analysis jobs; fix attempts go through `runFixAttempt` + sandbox; correlator/SEAL sweepers tick from API services (`constellate`, `seal/sweeper`, response sweep). Hybrid runners poll `/runners/v1/jobs` (enterprise).

## Console → phase map

| Console | Phase | Primary API area |
|---|---|---|
| `/security` | 1–2 | `/projects`, `/findings`, risk, fix |
| `/edgemap` `/alerts` `/shield` | 3 | `/platform` edgemap/pulse + ingest |
| `/incidents` `/entities` | 4 | constellate store / walk |
| `/agent` `/approvals` | 5 | agent loop + SEAL approvals |
| `/response` | 6 | playbooks / dry-run ledger / sweep |
| `/enterprise` | 7 | SSO/SCIM/domains/runners/WORM stub |
| `/exit` | 8 | isolation / dataroom / diligence stubs |
| `/settings` | cross | phase board + policies |

## Honesty

- Eng stubs and synthetic benches do **not** set `partnerExitClaim: true`.  
- Operator path: [console-operator-guide.md](../ops/console-operator-guide.md).  
- Scorecard: exit-gates-status.md.
