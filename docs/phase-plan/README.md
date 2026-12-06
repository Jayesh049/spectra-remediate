# SPECTRA phase plan

This folder turns the nine AI Security Engineer documents into a plan we can build from, one page per phase,
in plain words. The source documents and the tested starter kit live outside this repository:

```
AI_Security_Engineer_Phase_Docs/
  docs/          the nine documents (Phase 0 to Phase 8) and the overview
  starter-kit/   the code marked "tested" in the documents, with 192 passing tests
```

## The product in one line

Out of thousands of findings, show the few that can actually be reached in the code, are exposed on the
internet and are being probed right now, and hand over a fix that already builds and passes the tests.

Operator consoles: [ops/console-operator-guide.md](../ops/console-operator-guide.md). Processes / trust zones: [architecture/architecture-map.md](../architecture/architecture-map.md).

## How each phase narrows the list

| Step | Phase | What it removes |
|---|---|---|
| Everything the scanners find | 1 | Nothing yet: code, secrets and dependency findings, but only real ones |
| Can the code even reach it? | 2 | Findings in code nothing calls |
| Is it exposed and exploitable? | 2 and 3 | Findings on endpoints the internet cannot touch |
| Is someone probing it now? | 3 and 4 | The rest, leaving a handful of incidents |
| Fix it and prove the fix | 2 and 5 | The work of writing the patch |
| Contain it safely | 6 | The wait for a human to log in somewhere |

## The phases

| Phase | Name | What you can say at the end | Page |
|---|---|---|---|
| 0 | Foundations | One customer can never see another one, every change is recorded, and scan quality is measured | [phase-0.md](phase-0.md) — **built** (AUD-01…06 tip-anchor) |
| 1 | MVP scanner | It found real issues in our repository, and comments only on new ones in pull requests | [phase-1.md](phase-1.md) — **built** |
| 2 | Noise reduction and verified fixes | We look at ten things instead of four hundred, and half arrive as a fix we can merge | [phase-2.md](phase-2.md) — **built** |
| 3 | API discovery and runtime signals | We know which endpoints exist, which are exposed, and which are being hit | [phase-3.md](phase-3.md) — **built** (waiver 2026-12-06; EDGEMAP + DET + PRV-01 + PULSE + AttackLab + eval:discovery + L1/L2-local + collector contract; live soak diligence) |
| 4 | Entity graph and correlation | Five hundred alerts became five incidents we can read in a minute | [phase-4.md](phase-4.md) — **built** |
| 5 | AI security agent | It does the first hour of an investigation, and our coding agents check with it before committing | [phase-5.md](phase-5.md) — **built** (waiver 2026-12-06; eng Met; weekly/MCP adoption diligence) |
| 6 | Approved response | Containment takes one click, expires on its own and is fully recorded | [phase-6.md](phase-6.md) — **built** (human waiver 2026-12-05; partner dry-run + staging game-day diligence recommended) |
| 7 | Enterprise | SSO, SCIM, sessions, residency, hybrid runners | [phase-7.md](phase-7.md) — **built** (human waiver 2026-12-05; founderGates stay planned; soak/letters/WORM diligence recommended) |
| 8 | Exit readiness | Metrics/legal isolation a buyer can re-prove | [phase-8.md](phase-8.md) — **built** (human waiver 2026-12-05; diligence follow-ups non-blocking) |

## How we work

1. One phase at a time, in order. A phase does not start until the one before it has passed its gate.
2. When the code is done, the full test set for that phase runs, edge cases included, and the numbers are
   reported plainly, with the failures named.
3. You try it yourself. Only when you are satisfied does the next phase start.
4. Every step keeps the document's work package number (for example `WP-1.5`) and every test keeps its test ID
   (for example `T-P0-TEN-03`), so anything here can be traced back to the source document.

## Trying Phase 0

```bash
npm run db:pg        # local PostgreSQL 18, no Docker, leave it running
npm run db:migrate   # schema, roles, row-level security
npm run seed         # two demo tenants: demo and acme
npm test             # core suite (counts move — see phase-0/1 measured blocks); layered: npm run test:bar-b
npm run bench:security
npm run dev:api      # then sign in as each tenant and try the other tenant identifiers
```

Sign in with `owner@demo.aisecurity` / `demo-password` and `owner@acme.aisecurity` / `acme-password`.
What was measured is at the end of [phase-0.md](phase-0.md).

## Trying Phase 1

With the API and the console running (`npm run dev:api`, `npm run dev:web`):

1. Upload a project on the **Upload** page, or use `samples/zips/vulnerable-mern.zip`. Since Phase 1b it
   can be written in Java, Kotlin, C#, Go, PHP, Ruby, Python, JavaScript or TypeScript, in any mix, including
   Express, React, Angular and ASP.NET Core projects with EJS, Pug, Handlebars or Razor views.
2. Open **Security**, choose the project and press **Scan project**. The coverage panel says what was
   analysed and what was left out, and why.
3. Filter the findings, open one to see the code and how the data got there, and mark it as confirmed,
   not a problem, or accepted until a date. A dismissal asks for a reason, and the reason is kept.

`npm run test:scan` runs only the Phase 1 suites. `npm run e2e` runs Phase 0 and Phase 1 in Chrome against
its own database and servers (ports 3100 and 4100), leaving yours alone. `npm run bench:corpora` scores the
scanner on nine real vulnerable applications, once they are fetched. What was measured is at the end of
[phase-1.md](phase-1.md) and [phase-1b-all-stacks.md](phase-1b-all-stacks.md).

What the scanner checks for, per technology, against OWASP Top 10:2025 and the CWE Top 25, and the waves that
close the rest: [coverage-waves.md](coverage-waves.md). The Security page shows the same list live, under
"What we check".

## Trying Phase 2 (slice A)

1. Scan a project on **Security** as above. The list is now in priority order: Act, Attend, Track*, Track,
   each with a score and the reasons on the row. The Priority chips filter by bucket.
2. Open a finding: the drawer shows its priority, and **Open full page** shows every input behind it and
   how its bucket has moved.
3. Change the project's **Criticality** next to the project picker and watch the order inside each bucket
   change while the buckets stay put.
4. `npm run feeds:import -- --sizes` shows what the exploit-data downloads cost; `npm run feeds:import`
   imports what is on this machine and re-scores everything.

`npm run test:risk` runs the Phase 2 tests; `npm run bench:risk` compares the Phase 1 score with risk v2 on
the corpora. What was built and measured is in [phase-2.md](phase-2.md).

## Trying the API client

Added 7 October 2026 (Phase 3 territory): a request workspace inside the console, at **API client**
in the rail. Record: [../architecture/api-client.md](../architecture/api-client.md).

1. Choose a project. Type `http://localhost:4000/health` (the API itself) and press **Send**: the
   answer appears with its status, time, size, headers and body. Every send is recorded as your own
   test traffic, so **Live** shows it and no finding's risk moves because of it.
2. **Save as…** keeps the request in a collection; **New** makes one. Folders nest. Checks on the
   Checks tab are judged on every send (status, body text, headers, a JSON value at a path), no scripts.
3. **Import** takes a Postman collection (v2.0 or v2.1), a HAR file, a cURL command or a raw request.
   Any credential in it becomes a secret variable in a new environment; the value is never stored.
   **Export** gives a v2.1 collection back.
4. In **Environment**, variables give `{{names}}` their values. A variable marked secret is typed in
   your browser and stays there; it travels only inside the requests that use it and reads `<masked>`
   in history.
5. A host outside this computer is refused until an owner or admin authorises it in **Targets**
   after confirming the organisation owns it. The refusal says what would have been allowed.
6. **Run** sends a whole collection in order and shows each item passed, failed or in error.
7. **Run the upload** starts a copy of the project (IIS Express for a classic ASP.NET upload, once the
   project's Host run switch is on; containers for everything else, PHP with Apache and MariaDB and
   plain HTML included) and opens it through SPECTRA's proxy. Images that are not on this computer
   are listed with their size and downloaded only after you approve.

`npm run test:api-client` in `apps/api` runs its tests; `e2e/api-client.e2e.mjs` is the browser spec.

## What we already have

| Piece | Where | Used from |
|---|---|---|
| Fastify API, console, workers, fix adapters | `apps/api`, `apps/web`, `apps/worker`, `packages/` | Phase 0 onward |
| Scan rules and finding schema | `packages/scan-rules`, `packages/finding-schema` | Phase 1 |
| Python analysis: tree-sitter parsers, control-flow graphs | `apps/ml-python/spectra_analysis` | Phase 2 reachability |
| Vulnerable sample projects | `samples/` | Phase 0 benchmark corpus |
| API client: collections, environments, sends as test traffic, Postman import and export, running a copy of an upload in the browser | `apps/api/src/services/apiClient`, `apps/web/src/app/api-client` | Phase 3 (added 7 Oct 2026) |
| Marketing site | `site/` | Not part of these phases |
