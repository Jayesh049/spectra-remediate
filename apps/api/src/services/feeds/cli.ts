/**
 * npm run feeds:import (Phase 2, WP-2.1 and WP-2.3): bring the advisory store and the exploit feeds
 * up to date, rebuild the scanner's snapshot from the store, then re-score every tenant's findings.
 *
 *   npm run feeds:import -- --sizes                 what a download would cost (HEAD requests only)
 *   npm run feeds:import                            from the local copies: cached OSV zips, EPSS, KEV
 *   npm run feeds:import -- --download --only epss,kev
 *   npm run feeds:import -- --fixtures test/fixtures/feeds --no-snapshot
 *   npm run feeds:import -- --dry-run               read and count, write nothing
 *
 * Options
 *   --only osv,symbols,epss,kev   which feeds (default these four)
 *   --only wheels                 PyPI import names read from newest wheels (network: needs --download)
 *   --packages a,b                limit wheels to these PyPI packages (default: every PyPI package in the store)
 *   --only fixes                  changed functions of PyPI advisories, from their GitHub fix commits (network:
 *                                 needs --download and AI_PYTHON_URL; GITHUB_TOKEN raises the rate limit)
 *   --fix-limit N                 at most N advisories per run, in id order (default 200)
 *   --fix-offset N                skip N unmined PyPI candidates (default 0)
 *   --ecosystems npm,PyPI         which OSV ecosystems (default all eight)
 *   --raw vulns|all|none          which records keep their raw JSON (default vulns: not malicious-package reports)
 *   --epss-history changes|all    keep an EPSS row only when it moved (default), or every day
 *   --snapshot <file>             write the scanner snapshot here instead of the shared file
 *   --no-snapshot                 do not write a snapshot
 *   --no-rescore | --rescore-only
 *   --tenants id,id               re-score only these tenants
 *
 * The network is used only with --sizes or --download. The shared snapshot file, which the running API
 * and the tests read, is rewritten only after a complete OSV import of all eight ecosystems, never
 * after a partial one; a partial import can write to a file named with --snapshot.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { nanoid } from 'nanoid';
import { closePools, withAdmin } from '../../db/pg';
import { rescoreAllTenants } from '../risk/service';
import type { Ecosystem } from '../scan/dependencies';
import { loadSnapshot, osvDataDir } from '../scan/osv';
import { loadCuratedSymbols } from './curated';
import { parseEpss } from './epss';
import { githubDeps, GitHubLimitError, sidecarLineMapper } from './fixSources';
import { importNameRows, loadImportNameMap, normalisePackage } from './importNames';
import { parseKev } from './kev';
import { OSV_ECOSYSTEMS, parseOsvRecord, type ParsedRecord } from './osvRecord';
import { zipEntries } from './osvZip';
import { fixRefsOf, mineFixCommit, type PatchlensDeps } from './patchlens';
import { writeSnapshotAtomically } from './snapshotFile';
import { collectWheelImportNames, httpRangeReader } from './wheelMetadata';
import {
  download,
  EPSS_FILE,
  EPSS_URL,
  feedsDataDir,
  headSize,
  KEV_FILE,
  KEV_URL,
  megabytes,
  osvCachedZip,
  osvZipUrl,
  readCopy,
} from './sources';
import {
  exportSnapshot,
  IMPORT_BATCH_ROWS,
  insertEpss,
  knownCves,
  lockFeeds,
  pruneEcosystem,
  recordImport,
  replaceCuratedSymbols,
  replaceImportNames,
  pyPiFixCandidates,
  replaceMetadataImportNames,
  upsertFixDiffSymbols,
  upsertKev,
  upsertRecords,
  type RawPolicy,
} from './store';

type Feed = 'osv' | 'symbols' | 'epss' | 'kev' | 'wheels' | 'fixes';
/** Run by default. wheels and fixes read the network, so they run only when asked for by name. */
const DEFAULT_FEEDS: Feed[] = ['osv', 'symbols', 'epss', 'kev'];
const FEEDS: Feed[] = [...DEFAULT_FEEDS, 'wheels', 'fixes'];
const NETWORK_FEEDS: Feed[] = ['wheels', 'fixes'];

export interface ImportOptions {
  sizes: boolean;
  download: boolean;
  fixtures: string | null;
  only: Feed[];
  ecosystems: Ecosystem[];
  packages: string[] | null;
  fixLimit: number;
  fixOffset: number;
  raw: RawPolicy;
  epssHistory: 'changes' | 'all';
  snapshot: string | null;
  noSnapshot: boolean;
  rescore: 'yes' | 'no' | 'only';
  tenants: string[] | null;
  dryRun: boolean;
}

export function parseArgs(argv: readonly string[]): ImportOptions {
  const value = (flag: string): string | null => {
    const at = argv.indexOf(flag);
    if (at < 0) return null;
    const next = argv[at + 1];
    if (next === undefined || next.startsWith('--')) throw new Error(`${flag} needs a value`);
    return next;
  };
  const list = (flag: string): string[] | null => value(flag)?.split(',').map((s) => s.trim()).filter(Boolean) ?? null;

  const only = (list('--only') ?? DEFAULT_FEEDS) as Feed[];
  for (const feed of only) if (!FEEDS.includes(feed)) throw new Error(`--only: unknown feed ${feed} (one of ${FEEDS.join(', ')})`);
  const fixLimitText = value('--fix-limit') ?? '200';
  if (!/^[1-9]\d*$/.test(fixLimitText)) throw new Error('--fix-limit must be a positive whole number');
  const fixOffsetText = value('--fix-offset') ?? '0';
  if (!/^\d+$/.test(fixOffsetText)) throw new Error('--fix-offset must be a non-negative whole number');
  const ecosystems = (list('--ecosystems') ?? OSV_ECOSYSTEMS) as Ecosystem[];
  for (const e of ecosystems) if (!OSV_ECOSYSTEMS.includes(e)) throw new Error(`--ecosystems: unknown ecosystem ${e}`);
  const raw = (value('--raw') ?? 'vulns') as RawPolicy;
  if (!['vulns', 'all', 'none'].includes(raw)) throw new Error('--raw must be vulns, all or none');
  const epssHistory = (value('--epss-history') ?? 'changes') as 'changes' | 'all';
  if (!['changes', 'all'].includes(epssHistory)) throw new Error('--epss-history must be changes or all');
  const fixtures = value('--fixtures');
  if (fixtures && argv.includes('--download')) throw new Error('--fixtures and --download do not go together');

  return {
    sizes: argv.includes('--sizes'),
    download: argv.includes('--download'),
    fixtures: fixtures ? path.resolve(fixtures) : null,
    only,
    ecosystems,
    packages: list('--packages'),
    fixLimit: Number(fixLimitText),
    fixOffset: Number(fixOffsetText),
    raw,
    epssHistory,
    snapshot: value('--snapshot'),
    noSnapshot: argv.includes('--no-snapshot'),
    rescore: argv.includes('--rescore-only') ? 'only' : argv.includes('--no-rescore') ? 'no' : 'yes',
    tenants: list('--tenants'),
    dryRun: argv.includes('--dry-run'),
  };
}

function log(line: string): void {
  console.log(line);
}

function sha256(buffer: Buffer): string {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

/** What a download would fetch, from HEAD requests. */
async function printSizes(options: ImportOptions): Promise<void> {
  let total = 0;
  const show = async (label: string, url: string) => {
    const bytes = await headSize(url);
    total += bytes ?? 0;
    log(`${label.padEnd(12)} ${megabytes(bytes).padStart(12)}   ${url}`);
  };
  if (options.only.includes('osv')) for (const e of options.ecosystems) await show(`OSV ${e}`, osvZipUrl(e));
  if (options.only.includes('epss')) await show('EPSS', EPSS_URL);
  if (options.only.includes('kev')) await show('CISA KEV', KEV_URL);
  log(`${'total'.padEnd(12)} ${megabytes(total).padStart(12)}`);
}

/** The records of one ecosystem: from fixtures (plain JSON files), the cached zip, or a fresh download. */
async function osvRecordsOf(ecosystem: Ecosystem, options: ImportOptions): Promise<{ source: string; sha: string | null; records: Array<{ name: string; data: Buffer }> }> {
  if (options.fixtures) {
    const dir = path.join(options.fixtures, 'osv', ecosystem);
    if (!fs.existsSync(dir)) return { source: `fixtures ${dir}`, sha: null, records: [] };
    const records = fs.readdirSync(dir).filter((n) => n.endsWith('.json')).sort().map((name) => ({ name, data: fs.readFileSync(path.join(dir, name)) }));
    return { source: `fixtures ${dir}`, sha: null, records };
  }
  const file = osvCachedZip(ecosystem);
  const buffer = options.download ? await download(osvZipUrl(ecosystem), file) : readCopy(file, 'Run with --sizes, then --download after the download is approved.');
  const records = [...zipEntries(buffer)].filter((e) => e.name.endsWith('.json'));
  return { source: options.download ? osvZipUrl(ecosystem) : file, sha: sha256(buffer), records };
}

/**
 * OSV text is written in every language and full of typographic characters; a database in a
 * single-byte encoding (a Windows-locale local cluster is WIN1252) cannot store it and would fail in
 * the middle of an import. Refuse up front, with what to do instead.
 */
async function requireUtf8(): Promise<void> {
  const encoding = await withAdmin(async (client) => (await client.query<{ server_encoding: string }>('SHOW server_encoding')).rows[0].server_encoding);
  if (encoding.toUpperCase() !== 'UTF8') {
    throw new Error(
      `this database uses ${encoding}, which cannot hold OSV's text. Import into a UTF8 database ` +
        `(CREATE DATABASE ... ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0).`
    );
  }
}

async function importOsv(options: ImportOptions): Promise<{ complete: boolean }> {
  if (!options.dryRun && !options.fixtures) await requireUtf8();
  let complete = options.ecosystems.length === OSV_ECOSYSTEMS.length && !options.fixtures;
  for (const ecosystem of options.ecosystems) {
    const startedAt = new Date().toISOString();
    const started = Date.now();
    const { source, sha, records } = await osvRecordsOf(ecosystem, options);
    const parsed: ParsedRecord[] = [];
    let unreadable = 0;
    for (const record of records) {
      try {
        parsed.push(parseOsvRecord(JSON.parse(record.data.toString('utf8')), ecosystem, record.data));
      } catch (error) {
        unreadable += 1;
        if (unreadable <= 5) log(`  ${ecosystem}/${record.name}: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    if (unreadable) complete = false;

    if (options.dryRun) {
      const rawBytes = parsed.reduce((n, p) => n + (p.advisory.isMalicious && options.raw === 'vulns' ? 0 : options.raw === 'none' ? 0 : Buffer.byteLength(JSON.stringify(p.advisory.raw))), 0);
      const affected = parsed.reduce((n, p) => n + p.affected.length, 0);
      const symbols = parsed.reduce((n, p) => n + p.symbols.length, 0);
      const withdrawn = parsed.filter((p) => p.advisory.withdrawn).length;
      log(`${ecosystem.padEnd(10)} ${String(parsed.length).padStart(7)} records, ${affected} affected rows, ${symbols} symbols, ${withdrawn} withdrawn, raw JSON kept ${megabytes(rawBytes)} (dry run)`);
      continue;
    }

    const totals = { inserted: 0, updated: 0, unchanged: 0, pruned: 0 };
    await withAdmin(async (client) => {
      await client.query('BEGIN');
      try {
        await lockFeeds(client);
        for (let i = 0; i < parsed.length; i += IMPORT_BATCH_ROWS) {
          const result = await upsertRecords(client, ecosystem, parsed.slice(i, i + IMPORT_BATCH_ROWS), options.raw);
          totals.inserted += result.inserted;
          totals.updated += result.updated;
          totals.unchanged += result.unchanged;
        }
        // Only a complete read of a full export says what OSV no longer has; fixtures never do.
        if (!options.fixtures && !unreadable) totals.pruned = await pruneEcosystem(client, ecosystem, parsed.map((p) => p.advisory.id));
        await recordImport(client, {
          id: nanoid(),
          feed: 'osv',
          source,
          sha256: sha,
          startedAt,
          records: parsed.length,
          inserted: totals.inserted,
          updated: totals.updated,
          unchanged: totals.unchanged,
          detail: { ecosystem, pruned: totals.pruned, unreadable, raw: options.raw },
        });
        await client.query('COMMIT');
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      }
    });
    log(
      `${ecosystem.padEnd(10)} ${String(parsed.length).padStart(7)} records: ${totals.inserted} new, ${totals.updated} updated, ${totals.unchanged} unchanged, ${totals.pruned} rows pruned  ${((Date.now() - started) / 1000).toFixed(1)} s`
    );
  }
  return { complete };
}

async function importSymbols(options: ImportOptions): Promise<void> {
  // Every curated file is checked before anything is written (T-P2-ADV-03).
  const curated = loadCuratedSymbols();
  const names = importNameRows(loadImportNameMap(undefined, curated));
  if (options.dryRun) {
    log(`symbols    ${curated.length} curated entries, ${names.length} import names (dry run)`);
    return;
  }
  const startedAt = new Date().toISOString();
  await withAdmin(async (client) => {
    await client.query('BEGIN');
    try {
      await lockFeeds(client);
      const symbols = await replaceCuratedSymbols(client, curated);
      const written = await replaceImportNames(client, names);
      await recordImport(client, { id: nanoid(), feed: 'symbols', source: 'data/advisories/symbols', sha256: null, startedAt, records: curated.length, inserted: symbols.written, updated: 0, unchanged: 0, detail: { unmatched: symbols.unmatched } });
      await recordImport(client, { id: nanoid(), feed: 'import_names', source: 'data/advisories/import-names.yaml', sha256: null, startedAt, records: names.length, inserted: written, updated: 0, unchanged: 0, detail: {} });
      await client.query('COMMIT');
      log(`symbols    ${symbols.written} curated symbol rows, ${written} import names${symbols.unmatched.length ? `; no advisory for ${symbols.unmatched.join('; ')}` : ''}`);
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    }
  });
}

function feedFile(options: ImportOptions, name: string): string {
  if (!options.fixtures) return path.join(feedsDataDir(), name);
  // Fixtures may be saved gzipped or not.
  const plain = path.join(options.fixtures, name.replace(/\.gz$/, ''));
  return fs.existsSync(plain) ? plain : path.join(options.fixtures, name);
}

async function importEpss(options: ImportOptions): Promise<void> {
  const file = feedFile(options, EPSS_FILE);
  const buffer = options.download ? await download(EPSS_URL, file) : readCopy(file, 'Run with --sizes, then --download --only epss after the download is approved.');
  const parsed = parseEpss(buffer);
  if (options.dryRun) {
    log(`EPSS       ${parsed.rows.length} scores, model ${parsed.modelVersion}, scored ${parsed.scoreDate}, ${parsed.skipped} skipped (dry run)`);
    return;
  }
  const startedAt = new Date().toISOString();
  await withAdmin(async (client) => {
    await client.query('BEGIN');
    try {
      await lockFeeds(client);
      // Fixtures are small and every row is wanted; a real file is kept to the CVEs SPECTRA knows.
      const scope = options.fixtures ? null : await knownCves(client, loadSnapshot());
      const result = await insertEpss(client, parsed, { history: options.epssHistory, scope });
      await recordImport(client, {
        id: nanoid(),
        feed: 'epss',
        source: options.download ? EPSS_URL : file,
        sha256: sha256(buffer),
        startedAt,
        records: parsed.rows.length,
        inserted: result.inserted,
        updated: 0,
        unchanged: result.unchanged,
        detail: { modelVersion: parsed.modelVersion, scoreDate: parsed.scoreDate, outOfScope: result.outOfScope, skipped: parsed.skipped, history: options.epssHistory },
      });
      await client.query('COMMIT');
      log(`EPSS       ${parsed.rows.length} scores (model ${parsed.modelVersion}, ${parsed.scoreDate}): ${result.inserted} stored, ${result.unchanged} unchanged, ${result.outOfScope} for CVEs SPECTRA does not know`);
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    }
  });
}

async function importKev(options: ImportOptions): Promise<void> {
  const file = feedFile(options, KEV_FILE);
  const buffer = options.download ? await download(KEV_URL, file) : readCopy(file, 'Run with --sizes, then --download --only kev after the download is approved.');
  const parsed = parseKev(buffer);
  if (options.dryRun) {
    log(`CISA KEV   ${parsed.rows.length} entries, catalogue ${parsed.catalogVersion ?? 'unversioned'}, ${parsed.skipped} skipped (dry run)`);
    return;
  }
  const startedAt = new Date().toISOString();
  await withAdmin(async (client) => {
    await client.query('BEGIN');
    try {
      await lockFeeds(client);
      // A fixture is not the whole catalogue, so it never marks other entries as removed.
      const result = await upsertKev(client, parsed, { markMissing: !options.fixtures });
      await recordImport(client, {
        id: nanoid(),
        feed: 'kev',
        source: options.download ? KEV_URL : file,
        sha256: sha256(buffer),
        startedAt,
        records: parsed.rows.length,
        inserted: result.written,
        updated: 0,
        unchanged: 0,
        detail: { catalogVersion: parsed.catalogVersion, dateReleased: parsed.dateReleased, removed: result.removed, skipped: parsed.skipped },
      });
      await client.query('COMMIT');
      log(`CISA KEV   ${parsed.rows.length} entries (catalogue ${parsed.catalogVersion ?? 'unversioned'}): ${result.written} written, ${result.removed} no longer listed`);
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    }
  });
}

/**
 * Import names of PyPI packages, read from their newest wheels (T-P2-ADV-05). Network only, so it runs
 * with --download. A package whose wheel cannot be read keeps the rows it had.
 */
async function importWheels(options: ImportOptions): Promise<void> {
  const packages = options.packages ?? (await withAdmin(async (client) => (await client.query<{ package: string }>(`SELECT DISTINCT package FROM spectra.advisory_affected WHERE ecosystem = 'PyPI' ORDER BY package`)).rows.map((r) => r.package)));
  if (options.dryRun) {
    log(`wheels     ${packages.length} PyPI packages would be read from their newest wheels (dry run)`);
    return;
  }
  const startedAt = new Date().toISOString();
  const fetchJson = async (url: string): Promise<unknown> => {
    const response = await fetch(url, {
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(20_000),
    });
    if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
    return response.json();
  };
  const { rows, failures, sources } = await collectWheelImportNames(packages, { fetchJson, reader: httpRangeReader() });
  const failed = new Set(failures.map((f) => normalisePackage('PyPI', f.package)));
  const readPackages = [...new Set(packages.map((p) => normalisePackage('PyPI', p)))].filter((p) => !failed.has(p));

  await withAdmin(async (client) => {
    await client.query('BEGIN');
    try {
      await lockFeeds(client);
      const written = await replaceMetadataImportNames(client, readPackages, rows);
      await recordImport(client, {
        id: nanoid(),
        feed: 'import_names',
        source: 'PyPI wheels (pypi.org JSON API, HTTP Range reads)',
        sha256: null,
        startedAt,
        records: packages.length,
        inserted: written,
        updated: 0,
        unchanged: 0,
        detail: { sources, failed: failures.length, failures: failures.slice(0, 50) },
      });
      await client.query('COMMIT');
      log(`wheels     ${written} import names from ${readPackages.length} packages (${sources['top_level.txt'] ?? 0} from top_level.txt, ${sources.RECORD ?? 0} from RECORD); ${failures.length} could not be read`);
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    }
  });
}

/**
 * The functions PyPI fixes changed, read from the GitHub fix commits that advisories name (PATCHLENS,
 * T-P2-ADV-04). Network only: GitHub, and the sidecar for the line-to-function mapping.
 *
 * Only advisories that name a GitHub commit as their fix and affect one PyPI package are mined. A
 * symbol is kept only when its top-level module is one of that package's import names (the wheel
 * metadata, or the normalised package name), so a monorepo commit that touched another package is
 * not credited here. A GitHub rate limit stops the run; any other failure is recorded per advisory.
 */
async function importFixes(options: ImportOptions): Promise<void> {
  const candidates = await withAdmin((client) => pyPiFixCandidates(client, options.fixLimit, options.fixOffset));
  if (options.dryRun) {
    log(`fixes      ${candidates.length} PyPI advisories with a GitHub fix commit, at most ${options.fixLimit} per run (dry run)`);
    return;
  }
  const sidecarUrl = (process.env.AI_PYTHON_URL ?? '').replace(/\/+$/, '');
  if (!sidecarUrl) {
    throw new Error('--only fixes maps changed lines to functions with the Python sidecar: set AI_PYTHON_URL (and AI_PYTHON_TOKEN when the sidecar has one)');
  }

  const names = await withAdmin(async (client) => (await client.query<{ package: string; import_name: string }>(`SELECT package, import_name FROM spectra.package_import_name WHERE ecosystem = 'PyPI'`)).rows);
  const allowed = new Map<string, Set<string>>();
  const allowedFor = (pkg: string): Set<string> => {
    const key = normalisePackage('PyPI', pkg);
    let set = allowed.get(key);
    if (!set) {
      set = new Set([key.replace(/-/g, '_')]);
      allowed.set(key, set);
    }
    return set;
  };
  for (const n of names) allowedFor(n.package).add(n.import_name);

  const deps: PatchlensDeps = {
    ...githubDeps(process.env.GITHUB_TOKEN ?? null),
    mapLines: sidecarLineMapper(sidecarUrl, process.env.AI_PYTHON_TOKEN ?? null),
  };
  const startedAt = new Date().toISOString();
  const rows: Array<{ advisoryId: string; ecosystem: Ecosystem; package: string; symbol: string; evidenceUrl: string }> = [];
  const seen = new Set<string>();
  const failures: Array<{ advisory: string; reason: string }> = [];
  let examined = 0;
  let outside = 0;
  let stopped: string | null = null;
  for (const candidate of candidates) {
    try {
      for (const ref of fixRefsOf(candidate.raw)) {
        const report = await mineFixCommit(ref, deps);
        for (const symbol of report.symbols) {
          if (!allowedFor(candidate.package).has(symbol.split('.')[0])) {
            outside += 1;
            continue;
          }
          const key = `${candidate.id}|${symbol}`;
          if (seen.has(key)) continue;
          seen.add(key);
          rows.push({ advisoryId: candidate.id, ecosystem: 'PyPI', package: candidate.package, symbol, evidenceUrl: ref.url });
        }
      }
      examined += 1;
    } catch (error) {
      if (error instanceof GitHubLimitError) {
        stopped = error.message;
        break;
      }
      failures.push({ advisory: candidate.id, reason: error instanceof Error ? error.message : String(error) });
    }
  }

  await withAdmin(async (client) => {
    await client.query('BEGIN');
    try {
      await lockFeeds(client);
      const written = await upsertFixDiffSymbols(client, rows);
      await recordImport(client, {
        id: nanoid(),
        feed: 'fixes',
        source: 'GitHub fix commits named by OSV advisories (PATCHLENS)',
        sha256: null,
        startedAt,
        records: candidates.length,
        inserted: written,
        updated: 0,
        unchanged: rows.length - written,
        detail: { examined, outsideImportNames: outside, failed: failures.length, failures: failures.slice(0, 50), stopped },
      });
      await client.query('COMMIT');
      log(
        `fixes      ${written} changed functions from ${examined} of ${candidates.length} PyPI advisories (${outside} outside the package's import names, ${failures.length} failed${stopped ? `; stopped: ${stopped}` : ''})`
      );
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    }
  });
}

async function writeSnapshot(options: ImportOptions, osvComplete: boolean): Promise<void> {
  if (options.noSnapshot || options.dryRun || !options.only.includes('osv')) return;
  const shared = path.join(osvDataDir(), 'osv-snapshot.json');
  const target = options.snapshot ? path.resolve(options.snapshot) : shared;
  if (target === shared && !osvComplete) {
    log('snapshot   not written: the shared snapshot is only rebuilt after a complete import of all eight ecosystems (use --snapshot <file> for a partial one)');
    return;
  }
  const snapshot = await withAdmin((client) =>
    exportSnapshot(client, { ecosystems: options.ecosystems, source: `SPECTRA advisory store (OSV exports, ${options.ecosystems.join(', ')}), withdrawn advisories left out` })
  );
  const { bytes, backup } = await writeSnapshotAtomically(target, snapshot);
  log(`snapshot   ${snapshot.advisories.length} advisories, ${megabytes(bytes)} -> ${target}${backup ? ` (previous kept as ${path.basename(backup)})` : ''}`);
}

async function rescore(options: ImportOptions): Promise<void> {
  if (options.rescore === 'no' || options.dryRun) return;
  const results = await rescoreAllTenants({ tenantIds: options.tenants ?? undefined });
  if (!results.length) {
    log('rescore    0 tenants visible to the owning role; nothing re-scored (on a hosted database, check the role can bypass row-level security)');
    return;
  }
  for (const r of results) {
    if (r.error) log(`rescore    ${r.tenantId}: failed: ${r.error}`);
    else log(`rescore    ${r.tenantId}: ${r.result!.scored} findings, ${r.result!.changed} changed bucket, ${r.result!.movedUp} moved up`);
  }
}

export async function runImport(options: ImportOptions): Promise<void> {
  if (options.sizes) return printSizes(options);
  if (options.only.some((f) => NETWORK_FEEDS.includes(f)) && !options.download && !options.dryRun) {
    throw new Error(`--only ${options.only.filter((f) => NETWORK_FEEDS.includes(f)).join(',')} reads the network: add --download to run it`);
  }
  if (options.rescore !== 'only') {
    let osvComplete = false;
    if (options.only.includes('osv')) osvComplete = (await importOsv(options)).complete;
    if (options.only.includes('symbols')) await importSymbols(options);
    if (options.only.includes('epss')) await importEpss(options);
    if (options.only.includes('kev')) await importKev(options);
    if (options.only.includes('wheels')) await importWheels(options);
    // After wheels: the import-name guard reads the names the wheels just stored.
    if (options.only.includes('fixes')) await importFixes(options);
    await writeSnapshot(options, osvComplete);
  }
  await rescore(options);
}

if (require.main === module) {
  runImport(parseArgs(process.argv.slice(2)))
    .then(() => closePools())
    .catch(async (error) => {
      console.error(error instanceof Error ? error.message : String(error));
      await closePools().catch(() => undefined);
      process.exit(1);
    });
}
