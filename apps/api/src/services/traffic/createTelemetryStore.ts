/**
 * Factory for Phase 3 TelemetryStore backends (Bar B).
 *
 * - No CLICKHOUSE_URL → InMemoryTelemetryStore (or file under artifacts/ when SPECTRA_TELEMETRY_FILE=1).
 * - CLICKHOUSE_URL set → ClickHouseTelemetryStore (HTTP fetch); fail closed unless
 *   SPECTRA_TELEMETRY_CH_HONEST_DOUBLE=1.
 */
import {
  FileTelemetryStore,
  InMemoryTelemetryStore,
  type TelemetryStore,
} from './telemetryStore';
import { ClickHouseTelemetryStore } from './clickhouseTelemetryStore';

export type TelemetryStoreBackend = 'memory' | 'file' | 'clickhouse' | 'clickhouse-honest-double';

export interface CreateTelemetryStoreResult {
  store: TelemetryStore;
  backend: TelemetryStoreBackend;
  notice?: string;
}

function envFlag(env: NodeJS.ProcessEnv, name: string): boolean {
  const v = env[name];
  return v === '1' || v === 'true';
}

export function createTelemetryStore(env: NodeJS.ProcessEnv = process.env): TelemetryStore {
  return createTelemetryStoreWithMeta(env).store;
}

export function createTelemetryStoreWithMeta(env: NodeJS.ProcessEnv = process.env): CreateTelemetryStoreResult {
  const url = env.CLICKHOUSE_URL?.trim();
  if (!url) {
    if (envFlag(env, 'SPECTRA_TELEMETRY_FILE')) {
      return { store: new FileTelemetryStore(), backend: 'file' };
    }
    return { store: new InMemoryTelemetryStore(), backend: 'memory' };
  }

  const honestDouble = envFlag(env, 'SPECTRA_TELEMETRY_CH_HONEST_DOUBLE');
  const store = new ClickHouseTelemetryStore({
    url,
    honestDouble,
    database: env.CLICKHOUSE_DATABASE?.trim() || 'default',
  });
  return {
    store,
    backend: honestDouble ? 'clickhouse-honest-double' : 'clickhouse',
    notice: honestDouble
      ? 'CLICKHOUSE_URL is set; SPECTRA_TELEMETRY_CH_HONEST_DOUBLE=1 allows in-memory fallback if ClickHouse is unreachable.'
      : undefined,
  };
}
