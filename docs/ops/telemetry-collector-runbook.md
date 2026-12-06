# Telemetry collector configuration (Phase 3)

**Status:** eng-owned customer contract written down. Does **not** claim Phase 3 **built**. Partner must still validate end-to-end with their OpenTelemetry Collector or gateway in production and attach a live 5k eps × 10 min soak report.

## Purpose

Document how a customer sends **privacy-stripped** HTTP telemetry to SPECTRA without request bodies, secrets, or raw PII. Satisfies the Phase 3 documentation item “collector configuration written down.” Phase 3 is **Built** via scorecard; live soak and partner-signed collector validation remain follow-up evidence recommended.

## Ingest endpoint

| Item | Value |
|------|--------|
| Method | `POST` |
| Path | `/ingest/v1/events` |
| Auth | `Authorization: Bearer sk_ingest_<…>` **or** `X-Ingest-Key: sk_ingest_<…>` |
| Body caps | **4 MiB** compressed on the wire; **32 MiB** after optional `Content-Encoding: gzip` (`ingestLimits.ts`) |
| EPS soft cap | Default **5_000 events/s** per tenant (`SPECTRA_INGEST_MAX_EPS`); over → `429` `ingest_rate_limited` (eng stub; not partner soak) |
| Body | `{ "events": [ … ], "projectId"?: "<uuid>" }` |
| Batch limit | Max **5_000** events per request (`413` if larger) |
| Mint keys | Console **Platform → ingest keys** / Settings Integrations, or `POST /platform/ingest-keys` |

Keys are shown once at creation. Rotate via console; revoked or unknown keys return `401`.

### Example

```http
POST /ingest/v1/events HTTP/1.1
Host: api.example.spectra
Authorization: Bearer sk_ingest_…
Content-Type: application/json

{
  "events": [
    { "method": "GET", "path": "/api/items", "status": 200, "ts": 1733400000000, "ua": "Mozilla/5.0" }
  ]
}
```

## Fields SPECTRA accepts (stripped shape)

Persisted after server-side `stripEvent` (see `T-P3-PRV-01`):

- `method`, `path` (normalized; secret query keys/values removed), `status`, `ts` (epoch ms)
- Optional: `ip`, `ua`, `projectId`

**Forbidden** (rejected or stripped server-side):

- Request/response **bodies**
- Header maps (`Authorization`, cookies, API keys, tokens)
- Free-form query secrets matching the strip allow-list heuristics

## Local redaction checklist (customer collector)

Before egress to SPECTRA:

1. Drop `http.request.body` / `http.response.body` and any attribute carrying payloads.
2. Drop `Authorization`, `Cookie`, `Set-Cookie`, and known API-key headers.
3. Prefer route templates over raw URLs with identifiers when available.
4. Hash or truncate client IPs per your policy before send.
5. Batch ≤ 5_000 stripped events; back-pressure rather than enlarge batches.

## OpenTelemetry Collector sketch

Use the OTLP HTTP receiver, then a transform + HTTP exporter that maps spans/logs to the stripped JSON above. **Do not** forward span attributes that carry bodies or credentials.

```yaml
# Illustrative — tune for your environment. Exporter posts to SPECTRA /ingest/v1/events.
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318

processors:
  batch:
    timeout: 5s
    send_batch_size: 1000
  attributes:
    actions:
      - key: http.request.body
        action: delete
      - key: http.response.body
        action: delete
      - key: http.request.header.authorization
        action: delete

exporters:
  # Customer-implemented HTTP exporter → POST /ingest/v1/events with ingest key.
  # Map: method, path/route, status, timestamp, optional ua/ip only.

service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [attributes, batch]
      exporters: [spectra_http_exporter]
```

## Gateway log alternative

If the customer sends **reverse-proxy access logs** only:

1. Parse to method, path, status, timestamp, client IP (optional).
2. Drop referer/query strings that may contain secrets.
3. Batch POST to `/ingest/v1/events` with the same ingest key.

## ClickHouse / storage backends

| Environment variable | Meaning |
|---------------------|---------|
| `CLICKHOUSE_URL` | Real ClickHouse HTTP endpoint when available |
| `SPECTRA_TELEMETRY_CH_HONEST_DOUBLE=1` | CI/local **honest double**: accepts stripped inserts, tolerates unreachable CH |
| (unset `CLICKHOUSE_URL`) | In-memory (default) or `SPECTRA_TELEMETRY_FILE=1` file backend for dev |
| `SPECTRA_TELEMETRY_RING` | Per-tenant in-memory ring size (default 50_000) |

Production volume proof (5k eps × 10 min, nothing dropped, p99 detection &lt; 1 min) requires a **live** ClickHouse cluster and load harness — **follow-up evidence recommended**.

## Eng verification

| Check | Command / proof |
|-------|-----------------|
| Privacy strip | `T-P3-PRV-01` — `apps/api/test/traffic-ingest.test.ts` (`npm test`) |
| Rule detectors | `T-P3-DET-01…06` — `apps/api/test/edgemap-detectors.test.ts` |
| AttackLab gold | `npm run lab:attack` (fixtures → `detectEvents` + L1 pulse-load) |
| Discovery recall | `npm run eval:discovery` (≥90% labelled fixture) |
| L1 load sanity | `npm run bench:pulse-load` |
| L2-local soak (eng) | `PULSE_LOAD_LEVEL=L2 PULSE_SOAK_DURATION_S=5 npm run bench:pulse-load` — **not** partner exit |

Phase 3 inject e2e: `SPECTRA_PHASE3_E2E=1` → `e2e/phase3-runtime.e2e.mjs`.

## Partner soak checklist (still open)

Attach a scorecard before any Built discussion:

1. Live `CLICKHOUSE_URL` (honest-double **off**).
2. Sustained **5_000 eps × 10 minutes** against `/ingest/v1/events`.
3. Offered vs accepted: **nothing dropped**.
4. Labelled probe → alert/detect **p99 &lt; 60_000 ms**.
5. Privacy re-check: no bodies/secrets in CH `telemetry.http_events`.
6. Artifact: JSON report path + operator sign-off.

Phase 3 is **Built** (human scorecard 2026-12-06). Until a live soak report exists, diligence stays open — do not invent `opsEvidenceFiled` or production FP numbers.

## Not in this document

- AttackLab full orchestration or IsolationForest training
- Per-framework live discovery accuracy on customer apps
- Customer-specific DPA or sub-processor sign-off
