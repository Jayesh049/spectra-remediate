# Phase 0: Foundations

**Source:** `docs/Phase_0_Foundations_and_Validation.md` · about 2 to 3 weeks in the document

## What this phase is

The things that are cheap to build now and expensive to add later: a database that cannot hand one customer's
data to another, a record of every change that nobody can quietly edit, and a way to measure whether our
scanning is any good. None of it is visible in the product, and everything after it depends on it.

## What you can do at the end

- Sign in as two different customers and be certain neither can see or reach the other's data, because the
  database itself refuses, not because the code remembered to filter.
- Open an audit trail and see every change, and know it has not been edited, because each entry is chained to
  the one before it.
- Run one command and get a score for our scanner: how much of what it reports is real, and how much it misses.
- Have every one of those checks run automatically on each change.

## The steps

| # | Step | Work package |
|---|---|---|
| 1 | Bring a local PostgreSQL that needs no Docker and no admin rights, and allow an installed server instead | WP-0.4 |
| 2 | Create the schema: tenants, users, memberships, and row-level security forced on every tenant table | WP-0.5 |
| 3 | Move the API off SQLite onto PostgreSQL, with one transaction per request that sets the tenant first | WP-0.5 |
| 4 | Sign-in, roles (owner, admin, analyst, developer, viewer) and API tokens, with the tenant taken from the session only | WP-0.6 |
| 5 | Hash-chained audit log, with a verifier that reports which entry broke | WP-0.7 |
| 6 | Benchmark harness and corpus v0: labelled samples, a runner, precision and recall per weakness type | WP-0.8 |
| 7 | Structured logs with request, tenant and user, and counters for scans and findings | WP-0.9 |
| 8 | Continuous integration that runs lint, types, tests, the isolation test and the benchmark | WP-0.3 |

Two work packages in the document are yours rather than build work, and are listed here so they are not
forgotten: **WP-0.1** customer discovery and design partners, and **WP-0.2** company, IP assignments and a
licence inventory.

## What we build it with

- **PostgreSQL** through the `embedded-postgres` package, which downloads its own server. An installed server is
  used instead when the `AISE_PG_*` settings are present.
- **node-postgres** in the API, replacing `node:sqlite`.
- **UUIDv7** identifiers, generated in the app unless the server is PostgreSQL 18, which has them built in.
- **Node's built-in test runner** for the API tests, **pytest** for the Python scoring.
- **GitHub Actions** for CI, with every action pinned by commit hash.

## What we reuse

- The starter kit's `tenancy.sql`: roles, the `enable_tenant_rls` procedure, the membership lookup policy and
  the hash-chained audit log with its verifier.
- The starter kit's `scoring.py`: precision, recall, duplicates and per-weakness scoring.
- The starter kit's `api_app.py` pattern: walking every route with another tenant's identifiers.
- Our own `samples/` projects as the first benchmark corpus.

## How we prove it works

**Tests**

- `T-P0-TEN-01` to `T-P0-TEN-10`: a request for another tenant's object returns 404, never 403; direct SQL as the
  application role returns nothing for another tenant; every tenant-owned table has forced row-level security;
  removing `FORCE` from one table makes the suite fail.
- `T-P0-AUD-01` to `T-P0-AUD-05`: every change writes an entry; editing or deleting an entry breaks the chain and
  the verifier names the entry.
- `T-P0-BENCH`: the scoring matches numbers worked out by hand on a small fixture, and the runner reports
  precision and recall per weakness type.

**Edge cases**

- A session that has expired, and one that is replayed after sign-out.
- An API token whose tenant was deleted.
- Two tenants making requests at the same moment.
- The migration run twice in a row.
- A benchmark run where the scanner finds nothing at all, and one where it reports something not in the corpus.
- A request with no tenant at all: it must fail closed, not fall back to the first tenant.

**By hand:** sign in as each demo tenant in two browsers and try to open the other one's findings by identifier.

## Completion gate

- Isolation tests green in CI, and proven to fail when the protection is removed.
- Audit tests green, with the verifier scheduled to run daily.
- The benchmark runs in CI and produces a report for corpus v0.
- A licence inventory exists and the licence check runs in CI.
- (Yours) 15 or more discovery conversations logged, three design partners signed, IP assignments signed.

## Not in this phase

New scanning ability, the GitHub App, fix generation, or console redesign. Phase 0 only makes the ground safe
to build on.

---

## What was built, and where it lives

| Step | Where |
|---|---|
| Local PostgreSQL, no Docker, no admin rights | `scripts/pg-dev.mjs` (`npm run db:pg`), PostgreSQL 18 unpacked into `data/pg` |
| Schema, roles and row-level security | `apps/api/src/db/migrations/0001_tenancy.sql` |
| Product tables on PostgreSQL | `apps/api/src/db/migrations/0002_product.sql`, runner `apps/api/src/db/migrate.ts` |
| Roles and API tokens | `0003_auth.sql`, `apps/api/src/plugins/roles.ts`, `apps/api/src/plugins/auth.ts` |
| Jobs taken without a tenant | `0004_jobs.sql` (`claim_job`), `apps/worker/src/index.ts` |
| One transaction per request, tenant first | `apps/api/src/db/pg.ts`, `apps/api/src/plugins/tenantScope.ts` |
| Hash-chained audit log and verifier | `0001_tenancy.sql`, `apps/api/src/services/audit.ts`, `npm run audit:verify` |
| Benchmark harness and corpus v0 | `benchmarks/` (`npm run bench:security`) |
| Structured logs | `apps/api/src/plugins/logging.ts` |
| Continuous integration | `.github/workflows/ci.yml` |

Two demo tenants are seeded, so isolation can be tried by hand: `owner@demo.aisecurity` / `demo-password`
and `owner@acme.aisecurity` / `acme-password`.

## The numbers, as measured

**Tests:** 86 passing, 0 failing, across 13 suites (`npm test`, about 5 seconds).

| Suite | Tests | What it covers |
|---|---|---|
| T-P0-TEN | 39 | Forced row-level security on all 13 tables, an application role with no `BYPASSRLS`, ten routes walked with another tenant's identifiers (404 every time, with the same route proven reachable for its owner), direct SQL, concurrent tenants, tokens and sessions |
| T-P0-AUD | 14 | Every change recorded, the chain checked entry by entry, editing, re-tenanting and deleting all detected and named, the application role refused `UPDATE` and `DELETE` by the database |
| T-P0-MIG and sessions | 7 | Migrations run twice change nothing, expired sessions, replayed sessions, requests with no tenant |
| Workflow, detector, SAST baseline | 26 | The existing six-stage remediation workflow, now on PostgreSQL |

**Benchmark (corpus v0):** 14 labelled vulnerable lines and two fully labelled safe files.

| Scanner | Precision | Recall | True | False | Missed |
|---|---|---|---|---|---|
| `detector` (used by remediation) | 100% | 100% | 14 | 0 | 0 |
| `sast` (used by the scan route) | 75% | 85.7% | 12 | 4 | 2 |

The gap is real and worth keeping in view: the older scan route stops at the first match per rule per file,
and flags a comment that merely mentions `dangerouslySetInnerHTML`. Phase 1 replaces that path. Floors that
fail CI are in `benchmarks/thresholds.json`.

**By hand:** signed in as both demo tenants against the running API. Each sees one finding and one project;
asking for the other tenant's finding or project by identifier returns 404, and a request with no credentials
returns 401.

## Still open from this phase

- **WP-0.1 and WP-0.2** (yours): discovery conversations, design partners, IP assignments, licence inventory.
  The exit gate's licence check in CI waits on that inventory.
- The verifier runs on demand (`npm run audit:verify`); scheduling it daily is a deployment decision.
- Deleting the newest audit entry cannot be detected by the chain alone. Eng provides
  `latestAuditTipHash` / `refuseAnchoredTipMismatch` / `verifyAuditWithAnchor` so a tip hash stored
  outside app reach can catch a truncated tail; scheduling the external write remains a deployment
  decision (same as daily `npm run audit:verify`).
