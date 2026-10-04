# Phase 3: API discovery and runtime signals

**Source:** `docs/Phase_3_API_Discovery_and_Runtime_Signals.md` · about 8 to 10 weeks in the document

## What this phase is

Phases 1 and 2 describe what could go wrong in the code. This phase adds what is happening in production: which
endpoints actually serve traffic, and which ones attackers are probing. Joining the two is the whole point. A
SQL injection finding on a handler that is taking scanner traffic right now is a different emergency from the
same finding on an internal job.

## What you can do at the end

- See every endpoint the code exposes: method, path, the handler, the file and line, and whether it checks
  authentication.
- Compare that with the OpenAPI document and see what drifted: in the code but undocumented, documented but gone.
- Receive traffic from the customer's OpenTelemetry collector or gateway logs, without bodies or secrets.
- See which endpoints are being probed, within a minute of it happening.
- Have "exposed" and "being probed" feed straight into the ranking from Phase 2.

## The steps

| # | Step | Work package |
|---|---|---|
| 1 | Route discovery: build the endpoint inventory from source, including the authentication applied to each | WP-3.1 |
| 2 | OpenAPI import and a drift report | WP-3.2 |
| 3 | Static checks for missing authentication and for object-level authorisation gaps | WP-3.3 |
| 4 | Telemetry ingestion: OpenTelemetry traces and gateway logs, with size and rate limits | WP-3.4 |
| 5 | Event store on ClickHouse with per-minute rollups | WP-3.5 |
| 6 | Detector framework and the rule-based detectors | WP-3.6 |
| 7 | Statistical and machine-learning detectors, each proven against recorded traffic | WP-3.7 |
| 8 | Join runtime route to code handler to finding, feeding the risk engine | WP-3.8 |
| 9 | An attack lab that generates labelled traffic for every detector | WP-3.9 |

## What we build it with

- Route discovery per framework: Flask, Django, FastAPI, Express, NestJS, and the frameworks our customers use.
- ClickHouse for events, because Postgres is the wrong shape for this volume.
- Detectors in three layers: rules first, then statistics, then models, each with a volume floor.
- The lab: deliberately vulnerable practice applications, attacked only inside our own environment.

## What we reuse

- Starter kit `routes_flask.py` and the `rules3/` pack (missing authentication, object-level authorisation),
  `ingest_limits.py` (bounded decompression), `clickhouse_schema.sql` and `runtime.py` (route templates, OTLP
  parsing, credential-attack, enumeration and session detectors).
- The Phase 2 risk engine, which gains two new inputs rather than being rewritten.

## How we prove it works

**Tests**

- Endpoint discovery against labelled fixtures and two public vulnerable applications.
- Every detector against recorded attack traffic and recorded benign traffic.
- `T-P3-PRV-01`: no request bodies, no secrets and no personal data are stored from telemetry.
- Load: sustained five thousand events a second on one node for ten minutes with nothing dropped.

**Edge cases**

- A framework we do not recognise, where paths must be clustered instead.
- Traffic for a route that no longer exists in the code.
- A burst of traffic from one address that is actually a corporate gateway.
- A customer who sends gateway logs only, with no traces.

**Numbers to hit:** 90% of endpoints discovered; 85% of live routes matched to a handler; 90% of lab attacks
detected within a minute; fewer than one false alert per application per day.

## Exit gate

- The four numbers above met.
- Five thousand events a second sustained, with detection latency under a minute at the 99th percentile.
- The privacy check passing, and the customer's collector configuration written down.

## Not in this phase

Grouping alerts into incidents. That is Phase 4. Here each alert stands alone.
