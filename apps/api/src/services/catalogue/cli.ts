/**
 * npm run catalogue:import: load MITRE's CWE catalogue into the database (Remediate search, 4 Oct 2026).
 *
 *   npm run catalogue:import                    the approved copy in %LOCALAPPDATA%\spectra\cwe, checked
 *                                               against data/catalogue/cwe.lock.json
 *   npm run catalogue:import -- --file <path>   another copy (.zip or .xml), e.g. a test fixture
 *   npm run catalogue:import -- --dry-run       read and count, write nothing
 *
 * Nothing is downloaded here. A newer MITRE release is fetched by hand after its size is approved, and
 * the lock file is updated with its checksum; until then the import refuses a file that does not match.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import AdmZip from 'adm-zip';
import { nanoid } from 'nanoid';
import { closePools, withAdmin } from '../../db/pg';
import { parseCweXml } from './cweXml';
import { loadAliases, lockCatalogue, recordImport, removeMissing, repoRoot, textFor, upsertEntries, withAliases } from './store';

interface Lock {
  url: string;
  file: string;
  entry: string;
  version: string;
  sha256: string;
}

export interface CatalogueImportOptions {
  file: string | null;
  dryRun: boolean;
}

export function parseArgs(argv: readonly string[]): CatalogueImportOptions {
  const at = argv.indexOf('--file');
  const file = at >= 0 ? argv[at + 1] : null;
  if (at >= 0 && (!file || file.startsWith('--'))) throw new Error('--file needs a path');
  return { file: file ? path.resolve(file) : null, dryRun: argv.includes('--dry-run') };
}

export function cweDataDir(): string {
  const base = process.env.LOCALAPPDATA ?? path.join(os.homedir(), '.local', 'share');
  return path.join(base, 'spectra', 'cwe');
}

function readLock(): Lock {
  return JSON.parse(fs.readFileSync(path.join(repoRoot(), 'data', 'catalogue', 'cwe.lock.json'), 'utf8')) as Lock;
}

/** The XML text and where it came from; the approved copy must match the lock's checksum. */
export function readCatalogueFile(options: CatalogueImportOptions): { xml: string; source: string; sha256: string } {
  const lock = readLock();
  const file = options.file ?? path.join(cweDataDir(), lock.file);
  if (!fs.existsSync(file)) {
    throw new Error(`no CWE catalogue at ${file}. Download ${lock.url} after its size is approved, into ${cweDataDir()}.`);
  }
  const buffer = fs.readFileSync(file);
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  if (!options.file && sha256 !== lock.sha256) {
    throw new Error(`${file} is not the approved release (sha256 ${sha256}, the lock says ${lock.sha256}). Update data/catalogue/cwe.lock.json only after the new file is approved.`);
  }
  if (/\.zip$/i.test(file)) {
    const zip = new AdmZip(buffer);
    const entry = zip.getEntries().find((e) => /\.xml$/i.test(e.entryName));
    if (!entry) throw new Error(`${file} has no XML file inside`);
    return { xml: entry.getData().toString('utf8'), source: file, sha256 };
  }
  return { xml: buffer.toString('utf8'), source: file, sha256 };
}

function log(line: string): void {
  console.log(line);
}

export async function runCatalogueImport(options: CatalogueImportOptions): Promise<{ entries: number; inserted: number; updated: number; removed: number; replacedCharacters: number }> {
  const started = Date.now();
  const startedAt = new Date().toISOString();
  const { xml, source, sha256 } = readCatalogueFile(options);
  const catalogue = parseCweXml(xml);
  const entries = withAliases(catalogue.entries, loadAliases(), { strict: !options.file });
  const weaknesses = entries.filter((e) => e.kind === 'weakness').length;
  const deprecated = entries.filter((e) => e.status === 'Deprecated').length;
  const mitigations = entries.reduce((n, e) => n + e.mitigations.length, 0);
  log(`CWE ${catalogue.version} (${catalogue.date ?? 'undated'}): ${entries.length} entries, ${weaknesses} weaknesses, ${entries.length - weaknesses} categories, ${deprecated} deprecated, ${mitigations} mitigations`);

  if (options.dryRun) return { entries: entries.length, inserted: 0, updated: 0, removed: 0, replacedCharacters: 0 };

  const result = await withAdmin(async (client) => {
    const encoding = (await client.query<{ server_encoding: string }>('SHOW server_encoding')).rows[0].server_encoding;
    const text = textFor(encoding);
    await client.query('BEGIN');
    try {
      await lockCatalogue(client);
      const written = await upsertEntries(client, entries, catalogue.version, text.fit);
      // Only the complete approved file says what MITRE no longer publishes; another file never prunes.
      const removed = options.file ? 0 : await removeMissing(client, entries.map((e) => e.id));
      await recordImport(client, {
        id: nanoid(),
        source,
        version: catalogue.version,
        sha256,
        startedAt,
        entries: entries.length,
        inserted: written.inserted,
        updated: written.updated,
        removed,
        detail: { date: catalogue.date, weaknesses, deprecated, mitigations, encoding, replacedCharacters: text.replaced() },
      });
      await client.query('COMMIT');
      return { ...written, removed, replacedCharacters: text.replaced(), encoding };
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    }
  });

  log(
    `catalogue  ${result.inserted} new, ${result.updated} updated, ${result.removed} removed  ${((Date.now() - started) / 1000).toFixed(1)} s` +
      (result.replacedCharacters ? `; ${result.replacedCharacters} characters this ${result.encoding} database cannot store were written as [U+XXXX]` : '')
  );
  return { entries: entries.length, inserted: result.inserted, updated: result.updated, removed: result.removed, replacedCharacters: result.replacedCharacters };
}

if (require.main === module) {
  runCatalogueImport(parseArgs(process.argv.slice(2)))
    .then(() => closePools())
    .catch(async (error) => {
      console.error(error instanceof Error ? error.message : String(error));
      await closePools().catch(() => undefined);
      process.exit(1);
    });
}
