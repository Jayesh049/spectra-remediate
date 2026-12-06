/**
 * ClickHouse volume store for stripped HTTP telemetry (Bar B / B5).
 *
 * Uses ClickHouse HTTP interface (fetch) — no native client package required.
 * Reads stay on the in-memory ring; inserts mirror to telemetry.http_events when reachable.
 * Never stores bodies or credentials.
 */
import { loadClickhouseSchemaStatements } from './chSchema';
import {
  assertStripped,
  InMemoryTelemetryStore,
  type StrippedTelemetryEvent,
  type TelemetryStore,
} from './telemetryStore';

export interface ClickHouseTelemetryStoreOptions {
  url: string;
  database?: string;
  /** When true, keep serving via in-memory ring if ClickHouse ping/insert fails (unit tests). */
  honestDouble?: boolean;
}

function formatTs(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}.${pad(d.getUTCMilliseconds(), 3)}`;
}

function joinUrl(base: string, path: string): string {
  return `${base.replace(/\/$/, '')}${path.startsWith('/') ? path : `/${path}`}`;
}

export class ClickHouseTelemetryStore extends InMemoryTelemetryStore implements TelemetryStore {
  override readonly kind = 'clickhouse';

  private schemaReady = false;
  private initPromise: Promise<void> | null = null;
  private writeChain: Promise<void> = Promise.resolve();
  private chDisabled = false;
  private chDisableReason: string | null = null;

  constructor(private readonly options: ClickHouseTelemetryStoreOptions) {
    super();
  }

  async prepare(): Promise<void> {
    await this.ensureReady();
  }

  chStatus(): { enabled: boolean; reason: string | null } {
    return { enabled: !this.chDisabled, reason: this.chDisableReason };
  }

  private async httpQuery(sql: string, opts?: { body?: string; format?: string }): Promise<Response> {
    const u = new URL(joinUrl(this.options.url, '/'));
    u.searchParams.set('query', sql);
    if (this.options.database) u.searchParams.set('database', this.options.database);
    return fetch(u, {
      method: opts?.body ? 'POST' : 'GET',
      headers: opts?.format ? { 'Content-Type': 'application/json' } : undefined,
      body: opts?.body,
      signal: AbortSignal.timeout(3000),
    });
  }

  private async ensureReady(): Promise<void> {
    if (this.chDisabled) return;
    if (this.schemaReady) return;
    if (!this.initPromise) {
      this.initPromise = this.initClickHouse().catch((err) => {
        this.initPromise = null;
        throw err;
      });
    }
    await this.initPromise;
  }

  private async initClickHouse(): Promise<void> {
    try {
      const ping = await this.httpQuery('SELECT 1');
      if (!ping.ok) throw new Error(`HTTP ${ping.status}`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.disableClickHouse(
        `ClickHouse ping failed for CLICKHOUSE_URL (${msg}). High-volume HTTP is not stored in Postgres RLS.`,
      );
      return;
    }

    for (const stmt of loadClickhouseSchemaStatements()) {
      const res = await this.httpQuery(stmt);
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(`schema apply failed: HTTP ${res.status} ${text.slice(0, 200)}`);
      }
    }
    this.schemaReady = true;
  }

  private disableClickHouse(reason: string): void {
    this.chDisabled = true;
    this.chDisableReason = reason;
    if (process.env.NODE_ENV !== 'test') {
      console.warn(`[telemetry] ${reason}`);
    }
  }

  private failClosedIfDisabled(): void {
    if (!this.chDisabled || this.options.honestDouble) return;
    throw new Error(this.chDisableReason ?? 'ClickHouse telemetry store unavailable (fail-closed).');
  }

  override insert(tenantId: string, events: readonly StrippedTelemetryEvent[]): void {
    for (const e of events) assertStripped(e);
    this.failClosedIfDisabled();
    super.insert(tenantId, events);
    if (this.chDisabled) return;

    const rows = events.map((e) =>
      JSON.stringify({
        tenant_id: tenantId,
        project_id: e.projectId ?? '',
        ts: formatTs(e.ts),
        method: e.method,
        path: e.path,
        status: e.status,
        source_ip: e.ip ?? '',
        user_agent: e.ua ?? '',
      }),
    );

    this.writeChain = this.writeChain
      .then(async () => {
        await this.ensureReady();
        if (this.chDisabled) return;
        const body = `${rows.join('\n')}\n`;
        const res = await this.httpQuery('INSERT INTO telemetry.http_events FORMAT JSONEachRow', {
          body,
          format: 'JSONEachRow',
        });
        if (!res.ok) {
          const text = await res.text().catch(() => '');
          throw new Error(`insert HTTP ${res.status}: ${text.slice(0, 200)}`);
        }
      })
      .catch((err) => {
        const msg = err instanceof Error ? err.message : String(err);
        if (this.options.honestDouble) {
          this.disableClickHouse(`ClickHouse insert failed (${msg}); using in-memory ring only.`);
          return;
        }
        this.disableClickHouse(
          `ClickHouse insert failed (${msg}). Fail-closed: further inserts will error.`,
        );
      });
  }

  async flush(): Promise<void> {
    try {
      await this.writeChain;
    } catch (err) {
      // Ensure callers always see fail-closed errors (writeChain may already be settled rejected).
      if (!this.options.honestDouble) throw err;
    }
    if (this.chDisabled && !this.options.honestDouble) {
      throw new Error(this.chDisableReason ?? 'ClickHouse telemetry store unavailable (fail-closed).');
    }
  }

  async close(): Promise<void> {
    await this.flush().catch(() => undefined);
  }
}
