# OTLP collector privacy checklist (Phase 3)

Eng stub runbook. Phase 3 is **Built** via scorecard; live collector / CH soak remain follow-up evidence recommended (do not invent filed ops evidence).

## Before sending traffic to `/ingest/v1/events`

1. Confirm collectors strip request bodies and `Authorization` before egress (`T-P3-PRV-01`).
2. Prefer SPECTRA ingest keys (`Authorization: Bearer sk_ingest_…` or `X-Ingest-Key`) over long-lived cloud credentials.
3. Set `CLICKHOUSE_URL` only when a real ClickHouse is reachable; otherwise the API uses in-memory/file with honest-double.
4. Keep `ALG_ROUTE_PULSE_ENABLED=0` in default CI until pulse-load L1 numbers are reviewed.
5. Follow the full contract in [telemetry-collector-runbook.md](../ops/telemetry-collector-runbook.md).

## Verification

- `npm run test -w @aisecurity/api -- test/traffic-ingest.test.ts` (T-P3-PRV-01)
- `npm run lab:attack` (AttackLab detector gold + L1 pulse-load)
- `npm run bench:pulse-load` (synthetic L1 only; optional `PULSE_LOAD_LEVEL=L2` for eng local soak)
- Partner path: live 5k eps × 10 min remains follow-up evidence recommended

## AttackLab

Labelled fixtures live under `labs/AttackLab/` (per-ruleId `detectEvents` gold). Full orchestration + partner soak remain follow-up evidence-open.
