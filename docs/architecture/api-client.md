# The API client: a request workspace inside SPECTRA

Added 7 October 2026. A tester builds a request, sends it, reads the whole answer, keeps it in a
collection with an environment, imports what Postman or a browser exported, and finds every send in
history and in Live. The same page can start a copy of an uploaded application and open it in the
browser through SPECTRA's own proxy.

It sits in Phase 3 (API discovery and runtime signals): a collection is one more source of what an
API is meant to do, and every send is runtime traffic the engine already knows how to read.

## Where a request may go

Three sources of permission, checked before the first byte and again on every redirect hop
(`apps/api/src/services/apiClient/targets.ts`):

| Source | Who decides | Recorded as |
|---|---|---|
| The computer the API runs on (localhost, 127.0.0.1, ::1) | always allowed | `loopback` |
| `SPECTRA_AUTHORIZED_HOSTS` in `.env` | whoever runs the server | `env_allowlist` |
| Hosts an owner or admin authorises on the page, after confirming the organisation owns them (`authorized_hosts`, audit `target.host_authorized` and `target.host_revoked`) | the tenant | `tenant_allowlist` |
| The running copy of an upload, by its origin or the proxy in front of it | a running app run | `app_run` |

Anything else is refused before anything is sent: 403 with the allow-list, an audit entry
`api_client.refused`, and a history row with outcome `refused`. A redirect that points outside the
scope stops the send at that hop: the first request went and was answered, so the answer is 200
with the run's outcome `refused` and a `refused` part naming the hop, the chain and the allow-list.
A host entry is a name or `*.suffix` (at least two labels after the star, never a public suffix such
as `*.co.uk` or `*.github.io`), never a scheme, a port, a path, an IPv6 literal or an internal or
reserved IPv4 address. Loopback names are always allowed and need no entry. For a host the tenant
authorised, the address the name resolves to is checked again at the moment of connecting
(`send.ts`, `guardedLookup`): a name that points, or is re-pointed, at an internal, link-local,
metadata or loopback address is refused, so DNS cannot carry a tenant into the server's own network.
The server's own list and loopback are not re-checked, because the operator chose them.

## What a send does

`POST /api-client/send` runs outside the per-request transaction, because a send may wait up to
30 seconds and a tenant connection must not be held that long. Two short transactions read the
variable layers and write the record.

1. The request is read strictly (`types.ts`): method, address, query and header rows, a body in one
   of five modes (none, raw, urlencoded, formdata, binary), and auth (inherit, none, bearer, basic,
   API key).
2. `{{variables}}` are filled in (`variables.ts`): secrets sent from the browser for this send,
   then the environment, then the collection, then what SPECTRA knows (`{{appUrl}}` of a running
   copy). A secret variable the browser did not send is unresolved, never filled from a lower layer,
   and a literal `{{x}}` never goes out: the send answers 400 `UNRESOLVED_VARIABLES`. A secret whose
   environment row is switched off is not used, as a plain row that is off. A variable whose value names
   itself, directly or through others, or a chain deeper than three, is unresolved too. A request that inherits
   its auth takes the nearest folder's that says, then the collection's, filled from the same layers;
   for a saved request the folder chain is read from the saved request itself, so a single send and a
   collection run send the same auth.
3. The request is built and sent on Node's `http` and `https` modules (`send.ts`): one deadline
   for the whole chain, redirects only when asked and at most five, each hop checked again, the
   answer read in full up to 2 MB and cut with a note past that, compressed answers decoded, text
   told from binary by content type or a NUL byte. TRACE goes only to this computer or a running
   copy, over plain http. The query typed in the address goes out exactly as written; Params rows and
   an API key in the query are added after it. Host, Content-Length, Transfer-Encoding and Connection
   rows are set from the address and the body, and the answer's `sent.notes` says a row was left out.
   An empty raw body is no body. Credentials typed into the address go out as Basic auth and leave the
   address. A connection that fails always has a reason, even when Node's own message is empty. A
   redirect to another origin drops every credential header (Authorization, Cookie, the API key header
   under whatever name it was given, and names such as X-Session-Token). An answer is read in the
   charset its Content-Type names.
4. Checks are judged (`checks.ts`), by the same evaluator a project's `spectra.checks.json` uses
   (`verification/runtimeCheck.ts`, `evaluateExpect`), plus `jsonEquals` for a value at a path. The
   evaluator sees a credential header with its value replaced by `<masked>`, so a failed "header
   absent" check never quotes a cookie or a token. An untitled check is stored untitled and named
   after what it checks when it is judged ("Status is 200").
5. The exchange goes through the traffic engine as source `probe` with `testTraffic: true`
   (`traffic.ts`): redacted, summarised, on the endpoint map, announced to Live, run through the
   passive analyzers.
6. The run is written once to `request_runs` (`history.ts`), bodies included. A send that went out and
   timed out is recorded as test traffic with no response; a refused send and a connection that never
   opened are not traffic. History is read newest first, 50 at a time; `before` (the createdAt of the
   oldest send shown) gives the next page.

### What history keeps, and what it never keeps

Full request and response bodies, up to 2 MB each, with timing, sizes and headers, because the
person needs to read them back. Never: the value of a credential header on either side
(Authorization, Cookie, Set-Cookie, API keys), credentials typed into the address, or any value that
came from a secret variable. Those read `<masked>`. A `Bearer` or `Basic` credential or a JWT in some
other header or in the address is masked too. In a body, only secret values and `Bearer ...` or
`Basic ...` credentials are masked: a bare token in a sign-in answer stays, because reading it back is
the point. Check details and errors are masked the same way, in history, in a collection run and in
the answer to the send.

Secret values are typed in the console and kept in that browser's storage per workspace and person;
signing out clears them. A send carries only the secrets its request uses, directly or through
another variable, and only rows that are switched on.

### Test traffic never raises exposure or risk

A send from the API client, or a click on the running copy through the proxy, is recorded like any
request and flagged. The flag is carried from `RawExchange.testTraffic` to `HttpSecurityRequest`,
stored as `traffic_events.test_traffic` and counted in `endpoints.test_hit_count` instead of
`hit_count` (`traffic/exposureMap.ts`). Three places read the difference:

- `security-core/risk.ts`: the "reachable through an observed endpoint" bonus needs `hitCount > 0`;
- `analyzers/enrich.ts`: `seenFromOutside` drops endpoints with test hits only before .NET
  correlation, so no `exposure: observed` evidence comes from a tester's own sends;
- `GET /live/summary` reports `testRequests` beside `requestsAnalyzed`.

Real traffic is unchanged: the flag is absent, `hitCount` is already 1 when the pipeline runs.

## Collections, environments, import and export

`collections.ts` keeps collections per project with a folder tree and saved requests, and
environments that give variables their values. Two rules hold on every write: a saved row never
holds a credential (a literal value in a credential header, a literal bearer token, basic password or
API key, or a variable value that looks like a token is refused with the reason and the advice to use
a secret variable), and a secret environment variable keeps its name and an empty value whatever was
sent.

`postman.ts` reads a Postman v2.0 or v2.1 export with its folders, order, url objects and disabled
rows, headers, bodies in every mode, auth at every level and collection variables; HAR, cURL and raw
HTTP come in through the report reader (`services/reports/requestParse.ts`) as one flat collection.
Scripts are counted and ignored. The credential rule turns a literal credential into a `{{variable}}`
and a secret variable in a new environment named after the collection, and drops the value. Export
is v2.1 and reads back the same.

## Running a whole collection

`collectionRun.ts`: the saved requests go out one after another in tree order, each resolved, checked
against the scope, sent, kept in history, recorded as test traffic and judged by its checks, exactly
as a single send is. No variable chaining between requests, because there are no scripts. The run is
a job in memory while it goes (`JobRegistry<Result, Progress>`, the console follows it once a
second) and a row in `collection_runs` for good, so a finished run survives a restart. Stopping
leaves the rest skipped. Before each item the run checks that its collection, request and
environment still exist: a deleted collection or environment ends the run, a deleted request is
skipped, and nothing more is sent for it. Anyone in the workspace who may send can follow or stop a
run, not only the person who started it.

## Running an uploaded application in the browser

`runSessions.ts` starts a copy of the upload and puts SPECTRA's reverse proxy in front of it.

| Upload | Runner | What runs |
|---|---|---|
| Classic ASP.NET (Global.asax and web.config, .NET Framework) | IIS Express on the API's computer, only when an owner or admin allowed it for the project (Host run) | the compiled application from `bin/`, every connection string pointed at nothing |
| Node, .NET (SDK style), Python, Java, Ruby, Go, plain PHP | containers (Podman or Docker), the stack's official image | the run profile's install, build and start |
| PHP with an `.htaccess` or MySQL calls (a XAMPP site) | containers: `php:8.3-apache` serving from `/var/www/html`, MariaDB next to it as `mysql` (root / root, empty database `app`), `mysqli` and `pdo_mysql` compiled at start | Apache, as XAMPP serves `htdocs` |
| Plain HTML | containers: the Python image's `http.server` | the folder as files |

`GET /api-client/app-runs/plan` says what would happen: runner, stack, the images and whether each
is on this computer with its approximate download size, what cannot run and why. An image that is
not there is never downloaded until the person approves it (`pullApproved`). Starting answers at
once with `starting`; the page follows the steps. Once the copy answers, the proxy listens on
127.0.0.1 and the browser opens that address: every click is test traffic, absolute redirects to the
copy are rewritten to the proxy (`proxy.ts`, `rewriteLocation`, off for the Live observers), and each
proxied exchange saves its endpoint at once, as a send does. One
copy per project and two per workspace run at once. A copy nobody has used for
`SPECTRA_APP_RUN_IDLE_MINUTES` (default 30) stops by itself; `app.close()` stops them all; rows left
`running` by a crash are closed at the next start, and nothing is killed that this process did not
start. `SPECTRA_APP_RUN=off` turns the whole thing off on a server.

Limits a copy lives with, and the page says so: an empty database and no outside services, no
Windows services or full IIS, WebSocket upgrades refused by the proxy, absolute links inside HTML
bypass the proxy, HTTPS-only applications do not work through the http proxy.

## Tables (migrations 0014 and 0015)

`authorized_hosts`, `request_collections`, `request_folders`, `saved_requests`,
`request_environments`, `request_runs` (write-once: UPDATE and DELETE revoked from the application
role; `target_kind` is null for a send refused before a target was known), `collection_runs`,
`app_run_sessions`, plus `traffic_events.test_traffic` and `endpoints.test_hit_count`. All of them
under forced row-level security like every other tenant table.

## Capabilities

| Action | Capability |
|---|---|
| send, run a collection, start or stop a copy | `scan.run` |
| save, import, change collections and environments | `project.write` |
| read collections, history, plans | `project.read` |
| authorise or revoke a host | `target.authorize` (owner, admin) |

## Tests

`npm run test:api-client` in `apps/api`: `api-client-traffic-guard`, `api-client-checks`,
`api-client-send` (a real local target: every method and body mode, caps, decoding, redirects,
refusals, the tenant allow-list through an injected lookup, variables, masking, the traffic row),
`api-client-collections` (CRUD, the credential rule, the rich Postman fixture, cURL and HAR, export
and re-import), `api-client-collection-run`, `api-client-app-run` (fake runners through
`configureAppRuns`), `api-client-qa-fixes` (one test per confirmed finding of the 8 October
Playwright QA) and `api-client-regressions` (one per finding the regression pass showed still open,
including the shared role, exposure and Live fixes). The browser spec is `e2e/api-client.e2e.mjs`. `tenancy.test.ts` covers the eight
tables and the cross-tenant 404s.
