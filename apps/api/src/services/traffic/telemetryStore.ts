/**
 * Phase 3 HTTP telemetry store (ClickHouse stand-in).
 *
 * High-volume stripped events must never land in Postgres RLS. This interface is the honest
 * boundary: InMemoryTelemetryStore by default, optional file under artifacts/ for persistence
 * across restarts. Raw bodies are rejected at the type level — only stripped events are stored.
 */
import fs from 'node:fs';
import path from 'node:path';
import { getArtifactsDir } from '../../db/client';

/** Privacy-safe event: method/path/status/ua/ip/timestamp only. Never a body or credential. */
export interface StrippedTelemetryEvent {
  method: string;
  path: string;
  status: number;
  ua?: string;
  ip?: string;
  ts: number;
  projectId?: string | null;
}

export interface TelemetrySummary {
  tenantId: string;
  projectId?: string | null;
  accepted: number;
  probedPaths: string[];
  recent: StrippedTelemetryEvent[];
  byPath: Array<{ path: string; count: number; methods: string[] }>;
}

export interface TelemetryStore {
  /** Backend discriminator (`memory` | `file` | `clickhouse`). */
  readonly kind?: string;
  insert(tenantId: string, events: readonly StrippedTelemetryEvent[]): void;
  markProbed(tenantId: string, projectId: string | null | undefined, paths: readonly string[]): void;
  isProbed(tenantId: string, projectId: string | null | undefined, path: string): boolean;
  /** Cheap project-scoped probe check (project ids are globally unique). */
  isProbedByProject(projectId: string, path: string): boolean;
  probedPaths(tenantId: string, projectId?: string | null): string[];
  summary(tenantId: string, projectId?: string | null, limit?: number): TelemetrySummary;
  clear(tenantId?: string): void;
}

interface TenantBucket {
  events: StrippedTelemetryEvent[];
  /** Normalized path templates seen in live traffic (tenant-wide and per project). */
  probed: Set<string>;
  probedByProject: Map<string, Set<string>>;
}

const MAX_EVENTS_PER_TENANT = Number(process.env.SPECTRA_TELEMETRY_RING ?? 50_000);

function bucketKey(projectId: string | null | undefined): string | null {
  return projectId && projectId.length > 0 ? projectId : null;
}

export class InMemoryTelemetryStore implements TelemetryStore {
  /** Subclasses may advertise file / clickhouse while reusing the ring. */
  readonly kind: 'memory' | 'file' | 'clickhouse' = 'memory';
  protected readonly tenants = new Map<string, TenantBucket>();

  protected bucket(tenantId: string): TenantBucket {
    let b = this.tenants.get(tenantId);
    if (!b) {
      b = { events: [], probed: new Set(), probedByProject: new Map() };
      this.tenants.set(tenantId, b);
    }
    return b;
  }

  insert(tenantId: string, events: readonly StrippedTelemetryEvent[]): void {
    const b = this.bucket(tenantId);
    for (const e of events) {
      assertStripped(e);
      b.events.push(e);
      const p = e.path;
      if (p) {
        b.probed.add(p);
        const pid = bucketKey(e.projectId);
        if (pid) {
          let set = b.probedByProject.get(pid);
          if (!set) b.probedByProject.set(pid, (set = new Set()));
          set.add(p);
        }
      }
    }
    if (b.events.length > MAX_EVENTS_PER_TENANT) {
      b.events.splice(0, b.events.length - MAX_EVENTS_PER_TENANT);
    }
  }

  markProbed(tenantId: string, projectId: string | null | undefined, paths: readonly string[]): void {
    const b = this.bucket(tenantId);
    const pid = bucketKey(projectId);
    for (const raw of paths) {
      const p = String(raw || '').trim();
      if (!p) continue;
      b.probed.add(p);
      if (pid) {
        let set = b.probedByProject.get(pid);
        if (!set) b.probedByProject.set(pid, (set = new Set()));
        set.add(p);
      }
    }
  }

  isProbed(tenantId: string, projectId: string | null | undefined, pathTemplate: string): boolean {
    const b = this.tenants.get(tenantId);
    if (!b) return false;
    if (b.probed.has(pathTemplate)) return true;
    const pid = bucketKey(projectId);
    if (pid) return b.probedByProject.get(pid)?.has(pathTemplate) ?? false;
    return false;
  }

  isProbedByProject(projectId: string, pathTemplate: string): boolean {
    if (!projectId || !pathTemplate) return false;
    for (const b of this.tenants.values()) {
      if (b.probedByProject.get(projectId)?.has(pathTemplate)) return true;
    }
    return false;
  }

  probedPaths(tenantId: string, projectId?: string | null): string[] {
    const b = this.tenants.get(tenantId);
    if (!b) return [];
    const pid = bucketKey(projectId);
    if (pid) {
      const set = b.probedByProject.get(pid);
      return set ? [...set].sort() : [];
    }
    return [...b.probed].sort();
  }

  summary(tenantId: string, projectId?: string | null, limit = 50): TelemetrySummary {
    const b = this.tenants.get(tenantId);
    const pid = bucketKey(projectId);
    const events = (b?.events ?? []).filter((e) => !pid || e.projectId === pid);
    const byPathMap = new Map<string, { count: number; methods: Set<string> }>();
    for (const e of events) {
      let row = byPathMap.get(e.path);
      if (!row) byPathMap.set(e.path, (row = { count: 0, methods: new Set() }));
      row.count += 1;
      row.methods.add(e.method);
    }
    return {
      tenantId,
      projectId: pid,
      accepted: events.length,
      probedPaths: this.probedPaths(tenantId, projectId),
      recent: events.slice(-limit).reverse(),
      byPath: [...byPathMap.entries()]
        .map(([p, v]) => ({ path: p, count: v.count, methods: [...v.methods].sort() }))
        .sort((a, b) => b.count - a.count),
    };
  }

  clear(tenantId?: string): void {
    if (tenantId) this.tenants.delete(tenantId);
    else this.tenants.clear();
  }
}

/** Optional file-backed store under artifacts/telemetry/ — still never writes raw bodies. */
export class FileTelemetryStore extends InMemoryTelemetryStore {
  override readonly kind = 'file';
  private readonly root: string;

  constructor(root?: string) {
    super();
    this.root = root ?? path.join(getArtifactsDir(), 'telemetry');
    fs.mkdirSync(this.root, { recursive: true });
  }

  private fileFor(tenantId: string): string {
    const safe = tenantId.replace(/[^a-zA-Z0-9_-]/g, '_');
    return path.join(this.root, `${safe}.json`);
  }

  private persist(tenantId: string): void {
    const b = this.bucket(tenantId);
    const payload = {
      events: b.events,
      probed: [...b.probed],
      probedByProject: Object.fromEntries([...b.probedByProject.entries()].map(([k, v]) => [k, [...v]])),
    };
    fs.writeFileSync(this.fileFor(tenantId), JSON.stringify(payload));
  }

  private load(tenantId: string): void {
    if (this.tenants.has(tenantId)) return;
    const file = this.fileFor(tenantId);
    if (!fs.existsSync(file)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(file, 'utf8')) as {
        events?: StrippedTelemetryEvent[];
        probed?: string[];
        probedByProject?: Record<string, string[]>;
      };
      const b = this.bucket(tenantId);
      for (const e of raw.events ?? []) {
        assertStripped(e);
        b.events.push(e);
      }
      for (const p of raw.probed ?? []) b.probed.add(p);
      for (const [pid, paths] of Object.entries(raw.probedByProject ?? {})) {
        b.probedByProject.set(pid, new Set(paths));
      }
    } catch {
      /* corrupt file: start empty */
    }
  }

  override insert(tenantId: string, events: readonly StrippedTelemetryEvent[]): void {
    this.load(tenantId);
    super.insert(tenantId, events);
    this.persist(tenantId);
  }

  override markProbed(tenantId: string, projectId: string | null | undefined, paths: readonly string[]): void {
    this.load(tenantId);
    super.markProbed(tenantId, projectId, paths);
    this.persist(tenantId);
  }

  override isProbed(tenantId: string, projectId: string | null | undefined, pathTemplate: string): boolean {
    this.load(tenantId);
    return super.isProbed(tenantId, projectId, pathTemplate);
  }

  override isProbedByProject(projectId: string, pathTemplate: string): boolean {
    // File store may not have every tenant loaded; scan known files for this project.
    if (super.isProbedByProject(projectId, pathTemplate)) return true;
    try {
      for (const name of fs.readdirSync(this.root)) {
        if (!name.endsWith('.json')) continue;
        const tenantId = name.slice(0, -'.json'.length);
        this.load(tenantId);
      }
    } catch {
      /* empty dir */
    }
    return super.isProbedByProject(projectId, pathTemplate);
  }

  override probedPaths(tenantId: string, projectId?: string | null): string[] {
    this.load(tenantId);
    return super.probedPaths(tenantId, projectId);
  }

  override summary(tenantId: string, projectId?: string | null, limit = 50): TelemetrySummary {
    this.load(tenantId);
    return super.summary(tenantId, projectId, limit);
  }
}

/** Refuse anything that looks like a credential or body sneaking into the store. */
export function assertStripped(event: StrippedTelemetryEvent): void {
  const allowed = new Set(['method', 'path', 'status', 'ua', 'ip', 'ts', 'projectId']);
  for (const key of Object.keys(event)) {
    if (!allowed.has(key)) {
      throw new Error(`telemetry event has forbidden field "${key}" — raw bodies/credentials must never be stored`);
    }
  }
  const blob = JSON.stringify(event);
  if (/\b(?:Authorization|Cookie|Bearer\s+[A-Za-z0-9\-._~+/]+=*)/i.test(blob)) {
    throw new Error('telemetry event appears to retain Authorization/Cookie — refused');
  }
  if (/"body"\s*:/.test(blob)) {
    throw new Error('telemetry event appears to retain a body — refused');
  }
}

let defaultStore: TelemetryStore | null = null;

/** Process-wide store. Uses createTelemetryStore (CLICKHOUSE_URL → ClickHouse; else in-memory/file). */
export function getTelemetryStore(): TelemetryStore {
  if (!defaultStore) {
    // Lazy require avoids circular load with clickhouseTelemetryStore → this module.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { createTelemetryStore } = require('./createTelemetryStore') as typeof import('./createTelemetryStore');
    defaultStore = createTelemetryStore();
  }
  return defaultStore;
}

/** Tests: swap or reset the process-wide store. */
export function setTelemetryStore(store: TelemetryStore | null): void {
  defaultStore = store;
}
