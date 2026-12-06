/**
 * Extract CONSTELLATE entities from a runtime alert detail blob
 * (and optional explicit detail.entities[]).
 */
import type { AffinityEntity } from './affinity';

const KIND_KEYS: Array<{ key: string; kind: string }> = [
  { key: 'ip', kind: 'ip' },
  { key: 'address', kind: 'address' },
  { key: 'path', kind: 'route' },
  { key: 'route', kind: 'route' },
  { key: 'session', kind: 'session' },
  { key: 'user', kind: 'user' },
  { key: 'actor', kind: 'actor' },
  { key: 'device', kind: 'device' },
  { key: 'key', kind: 'key' },
  { key: 'service', kind: 'service' },
  { key: 'finding', kind: 'finding' },
];

function pushUnique(out: AffinityEntity[], kind: string, value: unknown) {
  if (value == null) return;
  const v = String(value).trim();
  if (!v) return;
  if (out.some((e) => e.kind === kind && e.value === v)) return;
  out.push({ kind, value: v });
}

/** Map detector / ingest detail JSON into affinity entities. */
export function entitiesFromAlertDetail(detail: unknown): AffinityEntity[] {
  if (!detail || typeof detail !== 'object') return [];
  const d = detail as Record<string, unknown>;
  const out: AffinityEntity[] = [];

  if (Array.isArray(d.entities)) {
    for (const row of d.entities) {
      if (!row || typeof row !== 'object') continue;
      const r = row as { kind?: unknown; value?: unknown };
      if (r.kind != null && r.value != null) pushUnique(out, String(r.kind), r.value);
    }
  }

  for (const { key, kind } of KIND_KEYS) {
    pushUnique(out, kind, d[key]);
  }

  return out;
}
