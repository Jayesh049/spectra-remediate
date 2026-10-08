/**
 * Writing and reading the vulnerability catalogue (migration 0011).
 *
 * Writes go through the owning role, the way the advisory store's do: the application role can only
 * read the catalogue. Entries are written a batch per statement, because against a remote database
 * every statement is a round trip.
 */
import fs from 'node:fs';
import path from 'node:path';
import type { PoolClient } from 'pg';
import { parse as parseYaml } from 'yaml';
import { q } from '../../db/client';
import type { CweEntry } from './cweXml';

const BATCH = 500;

export function repoRoot(): string {
  return path.resolve(__dirname, '../../../../..');
}

/** data/catalogue/aliases.yaml: extra words per CWE id, lower-cased. */
export function loadAliases(file = path.join(repoRoot(), 'data', 'catalogue', 'aliases.yaml')): Map<number, string[]> {
  const raw = parseYaml(fs.readFileSync(file, 'utf8')) as Record<string, unknown>;
  const out = new Map<number, string[]>();
  for (const [key, value] of Object.entries(raw ?? {})) {
    const m = /^CWE-(\d+)$/.exec(key);
    if (!m) throw new Error(`${path.basename(file)}: "${key}" is not a CWE id (expected CWE-<number>)`);
    if (!Array.isArray(value) || value.some((v) => typeof v !== 'string' || !v.trim())) {
      throw new Error(`${path.basename(file)}: ${key} needs a list of words`);
    }
    out.set(Number(m[1]), (value as string[]).map((v) => v.trim().toLowerCase()));
  }
  return out;
}

/**
 * Merge MITRE's alternate terms with the curated words. Against the complete catalogue an alias for an
 * id it does not have is an error (a typo in aliases.yaml); a partial file, such as a test fixture,
 * simply has no entry to attach it to.
 */
export function withAliases(
  entries: readonly CweEntry[],
  aliases: ReadonlyMap<number, string[]>,
  options: { strict: boolean } = { strict: true }
): Array<CweEntry & { aliases: string[] }> {
  const known = new Set(entries.map((e) => e.cweId));
  const unknown = [...aliases.keys()].filter((id) => !known.has(id));
  if (options.strict && unknown.length) throw new Error(`aliases.yaml names CWE ids the catalogue does not have: ${unknown.map((id) => `CWE-${id}`).join(', ')}`);
  return entries.map((e) => ({
    ...e,
    aliases: [...new Set([...e.alternateTerms.map((t) => t.toLowerCase()), ...(aliases.get(e.cweId) ?? [])])],
  }));
}

// WIN1252 keeps ASCII, 0xA0-0xFF and these typographic characters in 0x80-0x9F.
const WIN1252_EXTRA = new Set('€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ');

/**
 * Text a database in a single-byte encoding cannot hold is written as [U+XXXX] rather than failing the
 * import; the import record counts how many characters that was. A UTF8 database keeps everything.
 */
export function textFor(encoding: string): { fit: (text: string) => string; replaced: () => number } {
  let replaced = 0;
  const enc = encoding.toUpperCase();
  if (enc === 'UTF8') return { fit: (t) => t, replaced: () => 0 };
  const allowed = (ch: string) => {
    const code = ch.codePointAt(0)!;
    if (code < 0x80) return true;
    if (enc === 'WIN1252') return (code >= 0xa0 && code <= 0xff) || WIN1252_EXTRA.has(ch);
    if (enc === 'LATIN1') return code <= 0xff;
    return false;
  };
  return {
    fit: (t) =>
      Array.from(t, (ch) => {
        if (allowed(ch)) return ch;
        replaced += 1;
        return `[U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}]`;
      }).join(''),
    replaced: () => replaced,
  };
}

/** One import at a time: a second one waits instead of interleaving its writes. */
export async function lockCatalogue(client: PoolClient): Promise<void> {
  await client.query(`SELECT pg_advisory_xact_lock(hashtext('spectra.catalogue_import'))`);
}

export async function upsertEntries(
  client: PoolClient,
  entries: ReadonlyArray<CweEntry & { aliases: string[] }>,
  version: string,
  fit: (text: string) => string
): Promise<{ inserted: number; updated: number }> {
  let inserted = 0;
  let updated = 0;
  const fitAll = (list: readonly string[]) => list.map(fit);
  for (let i = 0; i < entries.length; i += BATCH) {
    const batch = entries.slice(i, i + BATCH).map((e) => ({
      id: e.id,
      kind: e.kind,
      cwe_id: e.cweId,
      name: fit(e.name),
      abstraction: e.abstraction,
      status: e.status,
      description: fit(e.description),
      extended_description: fit(e.extendedDescription),
      aliases: fitAll(e.aliases),
      parents: e.parents,
      members: e.members,
      languages: fitAll(e.languages),
      mitigations: e.mitigations.map((m) => ({ ...m, phases: fitAll(m.phases), strategy: m.strategy && fit(m.strategy), description: fit(m.description), effectiveness: m.effectiveness && fit(m.effectiveness) })),
      consequences: e.consequences.map((c) => ({ scopes: fitAll(c.scopes), impacts: fitAll(c.impacts) })),
      taxonomy: e.taxonomy.map((t) => ({ taxonomy: fit(t.taxonomy), entryId: t.entryId && fit(t.entryId), entryName: t.entryName && fit(t.entryName) })),
      observed_cves: e.observedCves,
      usage: e.usage,
    }));
    const { rows } = await client.query<{ inserted: boolean }>(
      `INSERT INTO spectra.catalogue_entry AS c
              (id, source, kind, cwe_id, name, abstraction, status, description, extended_description, aliases,
               parents, members, languages, mitigations, consequences, taxonomy, observed_cves, usage, search,
               source_version, imported_at)
       SELECT x.id, 'cwe', x.kind, x.cwe_id, x.name, x.abstraction, x.status, x.description, x.extended_description,
              x.aliases, x.parents, x.members, x.languages, x.mitigations, x.consequences, x.taxonomy, x.observed_cves,
              x.usage,
              setweight(to_tsvector('english', x.name), 'A')
                || setweight(to_tsvector('english', array_to_string(x.aliases, ' ')), 'A')
                || setweight(to_tsvector('english', x.description), 'B')
                || setweight(to_tsvector('english', x.extended_description), 'C'),
              $2, now()
         FROM jsonb_to_recordset($1::jsonb) AS x(
              id text, kind text, cwe_id integer, name text, abstraction text, status text, description text,
              extended_description text, aliases text[], parents integer[], members integer[], languages text[],
              mitigations jsonb, consequences jsonb, taxonomy jsonb, observed_cves text[], usage text)
       ON CONFLICT (id) DO UPDATE SET
              kind = excluded.kind, cwe_id = excluded.cwe_id, name = excluded.name, abstraction = excluded.abstraction,
              status = excluded.status, description = excluded.description,
              extended_description = excluded.extended_description, aliases = excluded.aliases,
              parents = excluded.parents, members = excluded.members, languages = excluded.languages,
              mitigations = excluded.mitigations, consequences = excluded.consequences, taxonomy = excluded.taxonomy,
              observed_cves = excluded.observed_cves, usage = excluded.usage, search = excluded.search,
              source_version = excluded.source_version, imported_at = excluded.imported_at
       RETURNING (xmax = 0) AS inserted`,
      [JSON.stringify(batch), version]
    );
    for (const row of rows) {
      if (row.inserted) inserted += 1;
      else updated += 1;
    }
  }
  return { inserted, updated };
}

/** Entries MITRE no longer publishes leave the catalogue (a complete file says what is gone). */
export async function removeMissing(client: PoolClient, keep: readonly string[]): Promise<number> {
  const result = await client.query(`DELETE FROM spectra.catalogue_entry WHERE source = 'cwe' AND NOT (id = ANY($1::text[]))`, [keep]);
  return result.rowCount ?? 0;
}

export async function recordImport(
  client: PoolClient,
  row: { id: string; source: string; version: string; sha256: string | null; startedAt: string; entries: number; inserted: number; updated: number; removed: number; detail: Record<string, unknown> }
): Promise<void> {
  await client.query(
    `INSERT INTO spectra.catalogue_import (id, source, version, sha256, started_at, finished_at, entries, inserted, updated, removed, detail)
     VALUES ($1, $2, $3, $4, $5, now(), $6, $7, $8, $9, $10::jsonb)`,
    [row.id, row.source, row.version, row.sha256, row.startedAt, row.entries, row.inserted, row.updated, row.removed, JSON.stringify(row.detail)]
  );
}

// ---- reading (application role, inside a tenant transaction) -------------------------------------

export interface CatalogueEntryRow {
  id: string;
  kind: 'weakness' | 'category';
  cweId: number;
  name: string;
  abstraction: string | null;
  status: string;
  description: string;
  extendedDescription: string;
  aliases: string[];
  parents: number[];
  members: number[];
  languages: string[];
  mitigations: Array<{ phases: string[]; strategy: string | null; description: string; effectiveness: string | null }>;
  consequences: Array<{ scopes: string[]; impacts: string[] }>;
  taxonomy: Array<{ taxonomy: string; entryId: string | null; entryName: string | null }>;
  observedCves: string[];
  usage: string | null;
  sourceVersion: string;
}

function mapEntry(row: any): CatalogueEntryRow {
  return {
    id: row.id,
    kind: row.kind,
    cweId: row.cwe_id,
    name: row.name,
    abstraction: row.abstraction,
    status: row.status,
    description: row.description,
    extendedDescription: row.extended_description,
    aliases: row.aliases ?? [],
    parents: row.parents ?? [],
    members: row.members ?? [],
    languages: row.languages ?? [],
    mitigations: row.mitigations ?? [],
    consequences: row.consequences ?? [],
    taxonomy: row.taxonomy ?? [],
    observedCves: row.observed_cves ?? [],
    usage: row.usage,
    sourceVersion: row.source_version,
  };
}

export async function getEntries(cweIds: readonly number[]): Promise<CatalogueEntryRow[]> {
  if (!cweIds.length) return [];
  const rows = await q(`SELECT * FROM catalogue_entry WHERE cwe_id = ANY($1::int[]) ORDER BY cwe_id`, [cweIds]);
  return rows.map(mapEntry);
}

export interface CatalogueMatch {
  entry: CatalogueEntryRow;
  /** How the query matched: an exact alias or name word scores above a description match. */
  rank: number;
}

/**
 * Entries for a free-text query: an exact alias match first, then full-text rank over name, aliases
 * and description. Deprecated entries come last; the caller decides whether to show them.
 *
 * `phrase`, when given, is the query with fewer words taken out ("configuration and deploy
 * management" rather than "configuration deploy management"); it counts as an exact match too.
 */
export async function searchCatalogue(text: string, limit = 20, phrase?: string): Promise<CatalogueMatch[]> {
  const words = text.trim().toLowerCase();
  if (!words) return [];
  const exactPhrase = phrase?.trim().toLowerCase() || words;
  const rows = await q<any>(
    `SELECT c.*,
            (CASE WHEN $1 = ANY(c.aliases) OR $3 = ANY(c.aliases) OR lower(c.name) = $1 OR lower(c.name) = $3 THEN 10 ELSE 0 END)
              + ts_rank_cd(c.search, websearch_to_tsquery('english', $1)) * 4
              - (CASE WHEN c.status = 'Deprecated' THEN 5 ELSE 0 END) AS rank
       FROM catalogue_entry c
      WHERE c.aliases @> ARRAY[$1]::text[] OR c.aliases @> ARRAY[$3]::text[] OR c.search @@ websearch_to_tsquery('english', $1)
      ORDER BY rank DESC, c.cwe_id
      LIMIT $2`,
    [words, Math.min(Math.max(limit, 1), 100), exactPhrase]
  );
  return rows.map((row) => ({ entry: mapEntry(row), rank: Number(row.rank) }));
}

/** Every descendant of the given entries in the research tree (children, grandchildren ...), with them. */
export async function withDescendants(cweIds: readonly number[]): Promise<number[]> {
  if (!cweIds.length) return [];
  const rows = await q<{ cwe_id: number }>(
    `WITH RECURSIVE tree(cwe_id, depth) AS (
       SELECT unnest($1::int[]), 0
       UNION
       SELECT c.cwe_id, t.depth + 1 FROM catalogue_entry c JOIN tree t ON t.cwe_id = ANY(c.parents) WHERE t.depth < 6
     )
     SELECT DISTINCT cwe_id FROM tree`,
    [cweIds]
  );
  return rows.map((r) => r.cwe_id).sort((a, b) => a - b);
}

export async function catalogueVersion(): Promise<{ version: string; entries: number } | null> {
  const rows = await q<{ version: string; entries: number }>(
    `SELECT version, entries FROM catalogue_import WHERE finished_at IS NOT NULL ORDER BY finished_at DESC LIMIT 1`
  );
  return rows[0] ?? null;
}
