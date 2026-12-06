-- Phase 3 Bar B: high-volume stripped HTTP metadata (never bodies/secrets).
-- Adapted from starter-kit; tenant_id is text to match spectra.tenants.id.

CREATE DATABASE IF NOT EXISTS telemetry;

CREATE TABLE IF NOT EXISTS telemetry.http_events
(
    tenant_id   String,
    project_id  String DEFAULT '',
    ts          DateTime64(3, 'UTC'),
    method      LowCardinality(String),
    path        String,
    status      UInt16,
    source_ip   String DEFAULT '',
    user_agent  String DEFAULT '',
    retention_days UInt16 DEFAULT 30
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (tenant_id, project_id, ts)
TTL toDateTime(ts) + toIntervalDay(retention_days);

CREATE TABLE IF NOT EXISTS telemetry.route_minute
(
    tenant_id         String,
    project_id        String DEFAULT '',
    minute            DateTime('UTC'),
    path              String,
    requests          SimpleAggregateFunction(sum, UInt64),
    errors_4xx        SimpleAggregateFunction(sum, UInt64),
    errors_5xx        SimpleAggregateFunction(sum, UInt64)
)
ENGINE = AggregatingMergeTree
PARTITION BY toYYYYMMDD(minute)
ORDER BY (tenant_id, project_id, minute, path)
TTL minute + INTERVAL 90 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS telemetry.route_minute_mv TO telemetry.route_minute AS
SELECT
    tenant_id,
    project_id,
    toStartOfMinute(ts) AS minute,
    path,
    toUInt64(count()) AS requests,
    toUInt64(countIf(status BETWEEN 400 AND 499)) AS errors_4xx,
    toUInt64(countIf(status >= 500)) AS errors_5xx
FROM telemetry.http_events
GROUP BY tenant_id, project_id, minute, path;