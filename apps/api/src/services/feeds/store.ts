/**
 * Writing the advisory store and the exploit feeds (Phase 2, WP-2.1 and WP-2.3).
 *
 * These tables are reference data shared by every tenant, so they are written through the owning
 * role on an admin connection (the application role can only read them). Every write is one
 * statement per batch: against a remote database each statement is a round trip, and OSV's npm
 * export alone has over 200,000 records.
 *
 * An import is idempotent (T-P2-ADV-01): a record is written only when its `modified` time is newer
 * than the one stored, so running the same import twice changes nothing.
 */
import type { PoolClient } from 'pg';
import type { Ecosystem } from '../scan/dependencies';
import type { Advisory, AdvisorySnapshot } from '../scan/osv';
import type { CuratedEntry } from './curated';
import type { EpssFile } from './epss';
import { normalisePackage } from './importNames';
import type { KevFile } from './kev';
import { OSV_ECOSYSTEMS, snapshotAdvisoryOf, type ParsedRecord } from './osvRecord';

export const IMPORT_BATCH_ROWS = 1000;

/** Which records keep their raw JSON: all, none, or every one except malicious-package reports. */
export type RawPolicy = 'vulns' | 'all' | 'none';

export interface UpsertResult {
  inserted: number;
  updated: number;
  unchanged: number;
}

/** Serialises imports: two at once would interleave their batches. Held until the transaction ends. */
export async function lockFeeds(client: PoolClient): Promise<void> {
  await client.query(`SELECT pg_advisory_xact_lock(hashtextextended('spectra.feeds', 0))`);
}

function keepRaw(policy: RawPolicy, malicious: boolean): boolean {
  return policy === 'all' || (policy === 'vulns' && !malicious);
}

/**
 * Upsert one batch of parsed records for one ecosystem: the advisories, then their affected entries
 * and metadata symbols. Affected rows are rewritten for records that changed, and for unchanged
 * records that have no rows for this ecosystem yet (a GHSA record shared with another ecosystem
 * arrives once per export).
 */
export async function upsertRecords(client: PoolClient, ecosystem: Ecosystem, batch: readonly ParsedRecord[], policy: RawPolicy): Promise<UpsertResult> {
  if (!batch.length) return { inserted: 0, updated: 0, unchanged: 0 };

  const advisories = batch.map(({ advisory: a }) => ({
    id: a.id,
    aliases: a.aliases,
    summary: a.summary,
    modified: a.modified,
    published: a.published,
    withdrawn: a.withdrawn,
    cvss_vector: a.cvssVector,
    cvss_score: a.cvssScore,
    cvss_source: a.cvssSource,
    is_malicious: a.isMalicious,
    cwe_ids: a.cweIds,
    raw: keepRaw(policy, a.isMalicious) ? a.raw : null,
    raw_sha256: a.rawSha256,
  }));
  const { rows: written } = await client.query<{ id: string; inserted: boolean }>(
    `INSERT INTO spectra.advisory AS a
            (id, aliases, summary, modified, published, withdrawn, cvss_vector, cvss_score, cvss_source, is_malicious, cwe_ids, raw, raw_sha256)
     SELECT r.id, ARRAY(SELECT jsonb_array_elements_text(r.aliases)), r.summary, r.modified, r.published, r.withdrawn,
            r.cvss_vector, r.cvss_score, r.cvss_source, r.is_malicious,
            ARRAY(SELECT jsonb_array_elements_text(r.cwe_ids))::integer[], r.raw, r.raw_sha256
       FROM jsonb_to_recordset($1::jsonb) AS r(id text, aliases jsonb, summary text, modified timestamptz, published text,
            withdrawn timestamptz, cvss_vector text, cvss_score double precision, cvss_source text, is_malicious boolean,
            cwe_ids jsonb, raw jsonb, raw_sha256 text)
     ON CONFLICT (id) DO UPDATE
        SET aliases = excluded.aliases, summary = excluded.summary, modified = excluded.modified,
            published = excluded.published, withdrawn = excluded.withdrawn, cvss_vector = excluded.cvss_vector,
            cvss_score = excluded.cvss_score, cvss_source = excluded.cvss_source, is_malicious = excluded.is_malicious,
            cwe_ids = excluded.cwe_ids, raw = excluded.raw, raw_sha256 = excluded.raw_sha256, updated_at = now()
      WHERE a.modified < excluded.modified
     RETURNING a.id, (xmax = 0) AS inserted`,
    [JSON.stringify(advisories)]
  );
  const changed = new Set(written.map((r) => r.id));
  const inserted = written.filter((r) => r.inserted).length;

  // A changed record loses its rows in every ecosystem, not just this one: a GHSA record shared with
  // another ecosystem is rewritten there when that ecosystem's export is read, instead of keeping the
  // old ranges because its `modified` time already matches.
  if (changed.size) {
    const ids = [...changed];
    await client.query(`DELETE FROM spectra.advisory_affected WHERE advisory_id = ANY($1::text[])`, [ids]);
    await client.query(`DELETE FROM spectra.vulnerable_symbol WHERE source = 'metadata' AND advisory_id = ANY($1::text[])`, [ids]);
  }

  // Unchanged records still need this ecosystem's rows when it has none yet.
  const targetIds = new Set(changed);
  const unchangedIds = batch.map((p) => p.advisory.id).filter((id) => !changed.has(id));
  if (unchangedIds.length) {
    const { rows } = await client.query<{ advisory_id: string }>(
      `SELECT DISTINCT advisory_id FROM spectra.advisory_affected WHERE ecosystem = $1 AND advisory_id = ANY($2::text[])`,
      [ecosystem, unchangedIds]
    );
    const present = new Set(rows.map((r) => r.advisory_id));
    for (const id of unchangedIds) if (!present.has(id)) targetIds.add(id);
  }

  const targets = batch.filter((p) => targetIds.has(p.advisory.id));
  if (targets.length) {
    const affected = targets.flatMap((p) =>
      p.affected.map((a) => ({ advisory_id: a.advisoryId, ecosystem: a.ecosystem, entry_index: a.entryIndex, package: a.package, ranges: a.ranges, versions: a.versions }))
    );
    if (affected.length) {
      await client.query(
        `INSERT INTO spectra.advisory_affected (advisory_id, ecosystem, entry_index, package, ranges, versions)
         SELECT r.advisory_id, r.ecosystem, r.entry_index, r.package, r.ranges, ARRAY(SELECT jsonb_array_elements_text(r.versions))
           FROM jsonb_to_recordset($1::jsonb) AS r(advisory_id text, ecosystem text, entry_index smallint, package text, ranges jsonb, versions jsonb)`,
        [JSON.stringify(affected)]
      );
    }
    const symbols = targets.flatMap((p) =>
      p.symbols.map((s) => ({ advisory_id: s.advisoryId, ecosystem: s.ecosystem, package: s.package, symbol: s.symbol, source: s.source, confidence: s.confidence, evidence_url: s.evidenceUrl }))
    );
    if (symbols.length) {
      await client.query(
        `INSERT INTO spectra.vulnerable_symbol (advisory_id, ecosystem, package, symbol, source, confidence, evidence_url)
         SELECT r.advisory_id, r.ecosystem, r.package, r.symbol, r.source, r.confidence, r.evidence_url
           FROM jsonb_to_recordset($1::jsonb) AS r(advisory_id text, ecosystem text, package text, symbol text, source text, confidence text, evidence_url text)
         ON CONFLICT DO NOTHING`,
        [JSON.stringify(symbols)]
      );
    }
  }

  return { inserted, updated: written.length - inserted, unchanged: batch.length - written.length };
}

/**
 * After a complete read of one ecosystem's export: drop the affected rows and metadata symbols of
 * records the export no longer has, so the store says what OSV says today. The advisory rows stay;
 * a record that vanished from one ecosystem may still be in another.
 */
export async function pruneEcosystem(client: PoolClient, ecosystem: Ecosystem, idsInExport: readonly string[]): Promise<number> {
  await client.query(`CREATE TEMP TABLE IF NOT EXISTS feeds_seen_ids (id text COLLATE "C" PRIMARY KEY) ON COMMIT DROP`);
  await client.query(`TRUNCATE feeds_seen_ids`);
  for (let i = 0; i < idsInExport.length; i += 20000) {
    await client.query(`INSERT INTO feeds_seen_ids SELECT unnest($1::text[]) ON CONFLICT DO NOTHING`, [idsInExport.slice(i, i + 20000)]);
  }
  const removed = await client.query(
    `DELETE FROM spectra.advisory_affected af
      WHERE af.ecosystem = $1 AND NOT EXISTS (SELECT 1 FROM feeds_seen_ids s WHERE s.id = af.advisory_id)`,
    [ecosystem]
  );
  await client.query(
    `DELETE FROM spectra.vulnerable_symbol vs
      WHERE vs.ecosystem = $1 AND vs.source = 'metadata' AND NOT EXISTS (SELECT 1 FROM feeds_seen_ids s WHERE s.id = vs.advisory_id)`,
    [ecosystem]
  );
  return removed.rowCount ?? 0;
}

/**
 * Replace the curated symbols with the reviewed files. Each entry is tied to every advisory known by
 * its CVE that affects the same package; entries no advisory matches are returned, not guessed at.
 */
export async function replaceCuratedSymbols(client: PoolClient, entries: readonly CuratedEntry[]): Promise<{ written: number; unmatched: string[] }> {
  await client.query(`DELETE FROM spectra.vulnerable_symbol WHERE source = 'curated'`);
  const unmatched: string[] = [];
  const rows: Array<Record<string, unknown>> = [];
  for (const entry of entries) {
    const { rows: candidates } = await client.query<{ advisory_id: string; package: string }>(
      `SELECT DISTINCT af.advisory_id, af.package
         FROM spectra.advisory a JOIN spectra.advisory_affected af ON af.advisory_id = a.id
        WHERE (a.id = $1 OR a.aliases @> ARRAY[$1]) AND af.ecosystem = $2`,
      [entry.cve, entry.ecosystem]
    );
    const matching = candidates.filter((c) => normalisePackage(entry.ecosystem, c.package) === normalisePackage(entry.ecosystem, entry.package));
    if (!matching.length) {
      unmatched.push(`${entry.file}: ${entry.cve} ${entry.package}`);
      continue;
    }
    for (const c of matching) {
      for (const symbol of entry.symbols) {
        rows.push({ advisory_id: c.advisory_id, ecosystem: entry.ecosystem, package: c.package, symbol, source: 'curated', confidence: entry.confidence, evidence_url: entry.evidence, reviewed_by: entry.reviewedBy, note: entry.note });
      }
    }
  }
  if (rows.length) {
    await client.query(
      `INSERT INTO spectra.vulnerable_symbol (advisory_id, ecosystem, package, symbol, source, confidence, evidence_url, reviewed_by, note)
       SELECT r.advisory_id, r.ecosystem, r.package, r.symbol, r.source, r.confidence, r.evidence_url, r.reviewed_by, r.note
         FROM jsonb_to_recordset($1::jsonb) AS r(advisory_id text, ecosystem text, package text, symbol text, source text, confidence text, evidence_url text, reviewed_by text, note text)
       ON CONFLICT (advisory_id, ecosystem, package, symbol) DO UPDATE
          SET source = excluded.source, confidence = excluded.confidence, evidence_url = excluded.evidence_url,
              reviewed_by = excluded.reviewed_by, note = excluded.note, imported_at = now()`,
      [JSON.stringify(rows)]
    );
  }
  return { written: rows.length, unmatched };
}

/** Replace the reviewed import names. */
export async function replaceImportNames(client: PoolClient, rows: ReadonlyArray<{ ecosystem: Ecosystem; package: string; importName: string }>): Promise<number> {
  await client.query(`DELETE FROM spectra.package_import_name WHERE source = 'curated'`);
  if (!rows.length) return 0;
  await client.query(
    `INSERT INTO spectra.package_import_name (ecosystem, package, import_name, source)
     SELECT unnest($1::text[]), unnest($2::text[]), unnest($3::text[]), 'curated'
     ON CONFLICT DO NOTHING`,
    [rows.map((r) => r.ecosystem), rows.map((r) => r.package), rows.map((r) => r.importName)]
  );
  return rows.length;
}

/**
 * Refresh the import names read from wheels (T-P2-ADV-05). Only the packages that were read this time
 * lose their metadata rows, so a package whose wheel could not be read keeps what it had. A reviewed
 * (curated) name for the same package and import name is never replaced.
 */
export async function replaceMetadataImportNames(
  client: PoolClient,
  readPackages: readonly string[],
  rows: ReadonlyArray<{ ecosystem: Ecosystem; package: string; importName: string }>
): Promise<number> {
  if (readPackages.length) {
    await client.query(`DELETE FROM spectra.package_import_name WHERE source = 'metadata' AND ecosystem = 'PyPI' AND package = ANY($1::text[])`, [readPackages]);
  }
  if (!rows.length) return 0;
  await client.query(
    `INSERT INTO spectra.package_import_name (ecosystem, package, import_name, source)
     SELECT unnest($1::text[]), unnest($2::text[]), unnest($3::text[]), 'metadata'
     ON CONFLICT DO NOTHING`,
    [rows.map((r) => r.ecosystem), rows.map((r) => r.package), rows.map((r) => r.importName)]
  );
  return rows.length;
}

/**
 * Store the functions a fix commit changed (PATCHLENS, T-P2-ADV-04). Medium confidence, with the
 * commit as evidence. Never overwrites a reviewed (curated) or metadata row for the same symbol.
 */
export async function upsertFixDiffSymbols(
  client: PoolClient,
  rows: ReadonlyArray<{ advisoryId: string; ecosystem: Ecosystem; package: string; symbol: string; evidenceUrl: string }>
): Promise<number> {
  if (!rows.length) return 0;
  const result = await client.query(
    `INSERT INTO spectra.vulnerable_symbol (advisory_id, ecosystem, package, symbol, source, confidence, evidence_url)
     SELECT r.advisory_id, r.ecosystem, r.package, r.symbol, 'fix_diff', 'medium', r.evidence_url
       FROM jsonb_to_recordset($1::jsonb) AS r(advisory_id text, ecosystem text, package text, symbol text, evidence_url text)
     ON CONFLICT DO NOTHING`,
    [JSON.stringify(rows.map((r) => ({ advisory_id: r.advisoryId, ecosystem: r.ecosystem, package: r.package, symbol: r.symbol, evidence_url: r.evidenceUrl })))]
  );
  return result.rowCount ?? 0;
}

/**
 * The PyPI advisories PATCHLENS may mine: the stored record names a GitHub commit as its fix, and the
 * advisory affects exactly one PyPI package. Withdrawn advisories are left out. In id order, so a run
 * capped with a limit does the same work each time it is run with the same limit.
 */
export async function pyPiFixCandidates(
  client: PoolClient,
  limit: number,
  offset = 0
): Promise<Array<{ id: string; raw: { references?: Array<{ type?: string; url?: string }> }; package: string }>> {
  const { rows } = await client.query<{ id: string; raw: { references?: Array<{ type?: string; url?: string }> }; package: string }>(
    `SELECT a.id, a.raw, min(af.package) AS package
       FROM spectra.advisory a JOIN spectra.advisory_affected af ON af.advisory_id = a.id
      WHERE af.ecosystem = 'PyPI' AND a.raw IS NOT NULL AND a.withdrawn IS NULL
        AND EXISTS (SELECT 1 FROM jsonb_array_elements(a.raw -> 'references') r
                     WHERE r ->> 'type' = 'FIX' AND r ->> 'url' LIKE 'https://github.com/%/commit/%')
        AND NOT EXISTS (
          SELECT 1 FROM spectra.vulnerable_symbol vs
           WHERE vs.advisory_id = a.id AND vs.ecosystem = 'PyPI' AND vs.source = 'fix_diff'
        )
      GROUP BY a.id
     HAVING count(DISTINCT af.package) = 1
      ORDER BY a.id
      LIMIT $1 OFFSET $2`,
    [limit, offset]
  );
  return rows;
}

/** CVE ids the store or the scanner's snapshot knows, which is what EPSS rows are kept for. */
export async function knownCves(client: PoolClient, snapshot: AdvisorySnapshot | null): Promise<Set<string>> {
  const { rows } = await client.query<{ cve: string }>(
    `SELECT DISTINCT cve FROM (
       SELECT unnest(aliases) AS cve FROM spectra.advisory
       UNION ALL SELECT id FROM spectra.advisory
     ) ids WHERE cve LIKE 'CVE-%'`
  );
  const out = new Set(rows.map((r) => r.cve));
  for (const advisory of snapshot?.advisories ?? []) {
    for (const id of [advisory.id, ...(advisory.aliases ?? [])]) if (id.startsWith('CVE-')) out.add(id);
  }
  return out;
}

/**
 * Store a day's EPSS scores. With history 'changes', a row is added only for a CVE scored for the
 * first time, a new model, or a percentile that moved by 0.01 or more, which keeps a year of history
 * to the changes that matter. 'all' stores every row. `scope` limits the rows to CVEs SPECTRA knows.
 */
export async function insertEpss(
  client: PoolClient,
  file: EpssFile,
  options: { history: 'changes' | 'all'; scope: ReadonlySet<string> | null }
): Promise<{ inserted: number; unchanged: number; outOfScope: number }> {
  const inScope = options.scope ? file.rows.filter((r) => options.scope!.has(r.cve)) : file.rows;
  let candidates = inScope;
  if (options.history === 'changes' && inScope.length) {
    const latest = new Map<string, { percentile: number; model: string }>();
    for (let i = 0; i < inScope.length; i += 20000) {
      const { rows } = await client.query<{ cve: string; percentile: number; model_version: string }>(
        `SELECT DISTINCT ON (cve) cve, percentile, model_version FROM spectra.epss_score
          WHERE cve = ANY($1::text[]) ORDER BY cve, score_date DESC`,
        [inScope.slice(i, i + 20000).map((r) => r.cve)]
      );
      for (const r of rows) latest.set(r.cve, { percentile: r.percentile, model: r.model_version });
    }
    candidates = inScope.filter((r) => {
      const before = latest.get(r.cve);
      return !before || before.model !== file.modelVersion || Math.abs(before.percentile - r.percentile) >= 0.01;
    });
  }
  let inserted = 0;
  for (let i = 0; i < candidates.length; i += 5000) {
    const batch = candidates.slice(i, i + 5000);
    const result = await client.query(
      `INSERT INTO spectra.epss_score (cve, score_date, epss, percentile, model_version)
       SELECT u.cve, $2::date, u.epss, u.percentile, $3
         FROM unnest($1::text[], $4::double precision[], $5::double precision[]) AS u(cve, epss, percentile)
       ON CONFLICT (cve, score_date) DO NOTHING`,
      [batch.map((r) => r.cve), file.scoreDate, file.modelVersion, batch.map((r) => r.epss), batch.map((r) => r.percentile)]
    );
    inserted += result.rowCount ?? 0;
  }
  return { inserted, unchanged: inScope.length - inserted, outOfScope: file.rows.length - inScope.length };
}

/**
 * Store the KEV catalogue. With `markMissing` (a full catalogue), entries no longer listed get
 * removed_at and stop counting as exploited; a listed entry that had been removed counts again.
 */
export async function upsertKev(client: PoolClient, file: KevFile, options: { markMissing: boolean }): Promise<{ written: number; removed: number }> {
  const rows = file.rows.map((r) => ({
    cve: r.cve,
    date_added: r.dateAdded,
    due_date: r.dueDate,
    ransomware: r.ransomware,
    vendor_project: r.vendorProject,
    product: r.product,
    vulnerability_name: r.vulnerabilityName,
    catalog_version: file.catalogVersion,
  }));
  let written = 0;
  if (rows.length) {
    const result = await client.query(
      `INSERT INTO spectra.kev_entry (cve, date_added, due_date, ransomware, vendor_project, product, vulnerability_name, catalog_version)
       SELECT r.cve, r.date_added, r.due_date, r.ransomware, r.vendor_project, r.product, r.vulnerability_name, r.catalog_version
         FROM jsonb_to_recordset($1::jsonb) AS r(cve text, date_added date, due_date date, ransomware boolean, vendor_project text,
              product text, vulnerability_name text, catalog_version text)
       ON CONFLICT (cve) DO UPDATE
          SET date_added = excluded.date_added, due_date = excluded.due_date, ransomware = excluded.ransomware,
              vendor_project = excluded.vendor_project, product = excluded.product,
              vulnerability_name = excluded.vulnerability_name, catalog_version = excluded.catalog_version,
              removed_at = NULL, imported_at = now()`,
      [JSON.stringify(rows)]
    );
    written = result.rowCount ?? 0;
  }
  let removed = 0;
  if (options.markMissing) {
    const result = await client.query(
      `UPDATE spectra.kev_entry SET removed_at = now() WHERE removed_at IS NULL AND NOT (cve = ANY($1::text[]))`,
      [file.rows.map((r) => r.cve)]
    );
    removed = result.rowCount ?? 0;
  }
  return { written, removed };
}

export interface ImportRecord {
  id: string;
  feed: 'osv' | 'epss' | 'kev' | 'symbols' | 'import_names' | 'fixes';
  source: string;
  sha256: string | null;
  startedAt: string;
  records: number;
  inserted: number;
  updated: number;
  unchanged: number;
  detail: Record<string, unknown>;
}

export async function recordImport(client: PoolClient, row: ImportRecord): Promise<void> {
  await client.query(
    `INSERT INTO spectra.feed_import (id, feed, source, sha256, started_at, finished_at, records, inserted, updated, unchanged, detail)
     VALUES ($1, $2, $3, $4, $5, now(), $6, $7, $8, $9, $10)`,
    [row.id, row.feed, row.source, row.sha256, row.startedAt, row.records, row.inserted, row.updated, row.unchanged, JSON.stringify(row.detail)]
  );
}

/**
 * The scanner's snapshot, exported from the store: every affected entry of every record that is not
 * withdrawn, ecosystem by ecosystem, in the order of OSV's own exports, so matching (and which of two
 * advisories for one vulnerability is reported) is what it was when the refresh wrote the file.
 */
export async function exportSnapshot(client: PoolClient, options: { ecosystems?: readonly Ecosystem[]; source: string }): Promise<AdvisorySnapshot> {
  const advisories: Advisory[] = [];
  for (const ecosystem of options.ecosystems ?? OSV_ECOSYSTEMS) {
    const { rows } = await client.query<{
      advisory_id: string;
      package: string;
      ranges: Advisory['ranges'];
      versions: string[];
      aliases: string[];
      summary: string;
      cvss_score: number | null;
      published: string | null;
    }>(
      `SELECT af.advisory_id, af.package, af.ranges, af.versions, a.aliases, a.summary, a.cvss_score, a.published
         FROM spectra.advisory_affected af JOIN spectra.advisory a ON a.id = af.advisory_id
        WHERE af.ecosystem = $1 AND a.withdrawn IS NULL
        ORDER BY af.advisory_id, af.entry_index`,
      [ecosystem]
    );
    for (const r of rows) {
      advisories.push(
        snapshotAdvisoryOf(
          { id: r.advisory_id, aliases: r.aliases, summary: r.summary, cvssScore: r.cvss_score, published: r.published },
          { ecosystem, package: r.package, ranges: r.ranges ?? [], versions: r.versions }
        )
      );
    }
  }
  return { generatedAt: new Date().toISOString(), source: options.source, advisories };
}
