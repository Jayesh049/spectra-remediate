/**
 * B5: TelemetryStore factory + privacy assertions on stripped shapes.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  createTelemetryStore,
  createTelemetryStoreWithMeta,
} from '../src/services/traffic/createTelemetryStore';
import { ClickHouseTelemetryStore } from '../src/services/traffic/clickhouseTelemetryStore';
import {
  FileTelemetryStore,
  InMemoryTelemetryStore,
  assertStripped,
  type StrippedTelemetryEvent,
} from '../src/services/traffic/telemetryStore';
import { stripEvent } from '../src/services/traffic/ingest';
import { loadClickhouseSchemaStatements } from '../src/services/traffic/chSchema';

describe('TelemetryStore factory (B5)', () => {
  test('createTelemetryStore selects in-memory when CLICKHOUSE_URL unset', () => {
    const meta = createTelemetryStoreWithMeta({
      ...process.env,
      CLICKHOUSE_URL: '',
      SPECTRA_TELEMETRY_FILE: '',
    });
    assert.equal(meta.backend, 'memory');
    assert.ok(meta.store instanceof InMemoryTelemetryStore);
    assert.equal(meta.store.kind, 'memory');
  });

  test('createTelemetryStore selects file backend when SPECTRA_TELEMETRY_FILE=1', () => {
    const meta = createTelemetryStoreWithMeta({
      ...process.env,
      CLICKHOUSE_URL: '',
      SPECTRA_TELEMETRY_FILE: '1',
    });
    assert.equal(meta.backend, 'file');
    assert.ok(meta.store instanceof FileTelemetryStore);
    assert.equal(meta.store.kind, 'file');
  });

  test('createTelemetryStore selects ClickHouse when CLICKHOUSE_URL set', () => {
    const meta = createTelemetryStoreWithMeta({
      ...process.env,
      CLICKHOUSE_URL: 'http://127.0.0.1:8123',
      SPECTRA_TELEMETRY_CH_HONEST_DOUBLE: '',
    });
    assert.equal(meta.backend, 'clickhouse');
    assert.ok(meta.store instanceof ClickHouseTelemetryStore);
    assert.equal(meta.store.kind, 'clickhouse');
  });

  test('honest double tolerates unreachable ClickHouse and still accepts stripped inserts', async () => {
    const store = createTelemetryStore({
      ...process.env,
      CLICKHOUSE_URL: 'http://127.0.0.1:1',
      SPECTRA_TELEMETRY_CH_HONEST_DOUBLE: '1',
    });
    assert.ok(store instanceof ClickHouseTelemetryStore);
    const event: StrippedTelemetryEvent = {
      method: 'GET',
      path: '/health',
      status: 200,
      ts: Date.now(),
    };
    store.insert('tenant-factory', [event]);
    await (store as ClickHouseTelemetryStore).flush();
    const status = (store as ClickHouseTelemetryStore).chStatus();
    assert.equal(status.enabled, false);
    assert.ok(status.reason?.includes('ClickHouse'));
    const summary = store.summary('tenant-factory');
    assert.equal(summary.accepted, 1);
    await (store as ClickHouseTelemetryStore).close();
  });

  test('fail-closed rejects after ClickHouse ping fails', async () => {
    const store = createTelemetryStore({
      ...process.env,
      CLICKHOUSE_URL: 'http://127.0.0.1:1',
      SPECTRA_TELEMETRY_CH_HONEST_DOUBLE: '0',
    });
    const ch = store as ClickHouseTelemetryStore;
    const event: StrippedTelemetryEvent = {
      method: 'GET',
      path: '/nope',
      status: 500,
      ts: Date.now(),
    };
    ch.insert('tenant-fail', [event]);
    await assert.rejects(() => ch.flush(), /fail-closed|unavailable|ping failed|ClickHouse/i);
    assert.equal(ch.chStatus().enabled, false);
    assert.throws(
      () => ch.insert('tenant-fail', [event]),
      /fail-closed|unavailable|ping failed|insert failed|ClickHouse/i,
    );
    await ch.close().catch(() => undefined);
  });

  test('stripEvent + assertStripped refuse bodies and credential-like fields', () => {
    const stripped = stripEvent({
      method: 'POST',
      path: '/pay',
      status: 200,
      body: '{"secret":"x"}',
      headers: { Authorization: 'Bearer abcd' },
    });
    assert.ok(stripped);
    const json = JSON.stringify(stripped);
    assert.ok(!/"body"/i.test(json));
    assert.ok(!/Bearer/i.test(json));

    assert.throws(
      () =>
        assertStripped({
          method: 'GET',
          path: '/',
          status: 200,
          ts: 1,
          body: 'nope',
        } as StrippedTelemetryEvent),
      /forbidden field "body"/,
    );
  });

  test('clickhouse schema DDL is loadable for migrate smoke', () => {
    const stmts = loadClickhouseSchemaStatements();
    assert.ok(stmts.length >= 3);
    assert.ok(stmts.some((s) => s.includes('telemetry.http_events')));
    assert.ok(stmts.some((s) => s.includes('route_minute')));
  });
});