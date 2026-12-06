/** Shared CONSTELLATE console helpers (Phase 4). */

export type LinkedByEntity = {
  entity_type?: string;
  display?: string;
  key?: string;
  weight?: number;
};

export function parseLinkedBy(raw: string | null | undefined): LinkedByEntity[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as LinkedByEntity[];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function formatLinkedBy(raw: string | null | undefined): string {
  const rows = parseLinkedBy(raw);
  if (!rows.length) return raw?.trim() ? raw : '—';
  return rows
    .map((r) => {
      const label = r.display || r.key || '?';
      const kind = r.entity_type ? `${r.entity_type}:` : '';
      const weight = typeof r.weight === 'number' ? ` (${r.weight.toFixed(2)})` : '';
      return `${kind}${label}${weight}`;
    })
    .join(', ');
}

/** Unique shared entities across linked_by rows (why-grouped chips). */
export function uniqueWhyEntities(
  alerts: Array<{ linked_by?: string | null }>,
): Array<{ key: string; kind: string; display: string; weight?: number }> {
  const map = new Map<string, { key: string; kind: string; display: string; weight?: number }>();
  for (const a of alerts) {
    for (const row of parseLinkedBy(a.linked_by)) {
      const kind = row.entity_type || 'entity';
      const key = row.key || row.display || '';
      if (!key) continue;
      const id = `${kind}:${key}`;
      const prev = map.get(id);
      const weight = typeof row.weight === 'number' ? row.weight : undefined;
      if (!prev || (weight != null && (prev.weight == null || weight > prev.weight))) {
        map.set(id, {
          key,
          kind,
          display: row.display || key,
          weight,
        });
      }
    }
  }
  return [...map.values()].sort((a, b) => (b.weight ?? 0) - (a.weight ?? 0));
}

const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;

/** Split narrative into text + evidence UUID chips. */
export function narrativeParts(
  text: string,
  alertIds: Set<string>,
): Array<{ type: 'text' | 'chip'; value: string }> {
  const parts = String(text).split(UUID_RE);
  const ids = String(text).match(UUID_RE) ?? [];
  const out: Array<{ type: 'text' | 'chip'; value: string }> = [];
  for (let i = 0; i < parts.length; i += 1) {
    if (parts[i]) out.push({ type: 'text', value: parts[i] });
    const id = ids[i];
    if (id) {
      out.push({
        type: alertIds.has(id) ? 'chip' : 'text',
        value: id,
      });
    }
  }
  return out;
}

export function entityLabel(
  e: { kind?: string; key?: string | null; value?: string | null; label?: string | null } | undefined,
  fallbackId?: string,
): string {
  if (!e) return fallbackId ? `${fallbackId.slice(0, 8)}…` : '—';
  const key = e.key ?? e.value ?? '';
  if (e.label) return `${e.kind ?? 'entity'}:${e.label}`;
  if (key) return `${e.kind ?? 'entity'}:${key}`;
  return fallbackId ? `${fallbackId.slice(0, 8)}…` : '—';
}
