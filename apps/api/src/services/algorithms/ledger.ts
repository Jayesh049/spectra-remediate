/**
 * The sanitizer ledger (01 CLEANSE-INFER, P2, 22 October 2026): the API's side of it.
 *
 * The inference is Python (apps/ml-python/spectra_analysis/sanitizers). This module runs it as a
 * subprocess over the project's extracted source, before the scan and outside the scan's
 * transaction, caches the result beside the upload by a hash of the file set, keeps the ledger table
 * in step (a person's confirm or reject stays with the function's shape hash), and hands the scan
 * the entries a person has confirmed. Nothing here changes a finding.
 *
 * Anything that goes wrong (no interpreter, a crash, a timeout) gives an empty ledger and a scan that
 * is exactly what it would have been: the reason is returned for the scan's stats.
 */
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { nanoid } from 'nanoid';
import { exec, q } from '../../db/pg';
import { loadCleanseInferSettings } from './settings';

export interface ConfirmedSanitizer {
  id: string;
  fnHash: string;
  name: string;
  owner: string | null;
  language: string;
  path: string;
  lineStart: number;
  lineEnd: number;
  /** The sink classes the entry is confirmed for, with the inferred score of each. */
  classes: Record<string, number>;
}

export interface LedgerEntry {
  fnHash: string;
  name: string;
  qualifiedName: string;
  owner: string | null;
  arity: number;
  language: string;
  path: string;
  lineStart: number;
  lineEnd: number;
  classes: Record<string, { score: number; evidence: string[] }>;
}

export interface LedgerFile {
  format: number;
  analysisVersion: string;
  settingsVersion: string;
  files: number;
  functions: number;
  candidates: number;
  leaky: number;
  entries: LedgerEntry[];
  failures: Array<{ path: string; reason: string }>;
  elapsedMs: number;
}

export interface LedgerStats {
  ran: boolean;
  cached: boolean;
  entries: number;
  confirmed: number;
  elapsedMs: number;
  interpreter?: string;
  error?: string;
}

const REPO_ROOT = path.resolve(__dirname, '../../../../..');
const CACHE_FILE = 'sanitizer-ledger.json';

/** The interpreter that has the parser: the project's venv first, then whatever `python` is. */
export function analysisInterpreter(env: NodeJS.ProcessEnv = process.env): string {
  if (env.SPECTRA_ANALYSIS_PYTHON) return env.SPECTRA_ANALYSIS_PYTHON;
  const venv = path.join(REPO_ROOT, 'apps', 'ml-python', '.venv', os.platform() === 'win32' ? 'Scripts/python.exe' : 'bin/python');
  return fs.existsSync(venv) ? venv : 'python';
}

/** One hash for the files the ledger was computed from: the same upload gives the same hash. */
export function fileSetHash(files: Record<string, string>): string {
  const hash = crypto.createHash('sha256');
  for (const rel of Object.keys(files).sort()) {
    hash.update(rel).update('\0').update(crypto.createHash('sha256').update(files[rel]).digest()).update('\0');
  }
  return hash.digest('hex').slice(0, 24);
}

function runInference(repoDir: string, settingsFile: string, timeoutMs: number): Promise<LedgerFile> {
  const out = path.join(os.tmpdir(), `spectra-ledger-${nanoid(8)}.json`);
  const interpreter = analysisInterpreter();
  return new Promise((resolve, reject) => {
    execFile(
      interpreter,
      ['-m', 'spectra_analysis', 'sanitizers', repoDir, '--out', out, '--settings', settingsFile],
      { cwd: path.join(REPO_ROOT, 'apps', 'ml-python'), timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, env: { ...process.env, PYTHONIOENCODING: 'utf-8' }, windowsHide: true },
      (error, _stdout, stderr) => {
        try {
          if (error) {
            reject(new Error(`${path.basename(interpreter)}: ${error.message.split('\n')[0]}${stderr ? `: ${stderr.trim().split('\n').slice(-1)[0]}` : ''}`));
            return;
          }
          resolve(JSON.parse(fs.readFileSync(out, 'utf8')) as LedgerFile);
        } catch (parseError) {
          reject(parseError);
        } finally {
          fs.rmSync(out, { force: true });
        }
      }
    );
  });
}

/**
 * Bring the project's ledger up to date and return the confirmed entries for this file set.
 * `repoDir` is the extracted source on disk; `files` is what the scan will read, for the cache key.
 * Runs inside a tenant scope (it writes the ledger table).
 */
export async function refreshLedger(input: {
  tenantId: string;
  projectId: string;
  repoDir: string;
  files: Record<string, string>;
  timeoutMs?: number;
}): Promise<{ confirmed: ConfirmedSanitizer[]; stats: LedgerStats }> {
  const started = Date.now();
  const settings = loadCleanseInferSettings();
  const version = `${settings.version}:${fileSetHash(input.files)}`;
  const cachePath = path.join(path.dirname(input.repoDir), CACHE_FILE);

  let ledger: LedgerFile | null = null;
  let cached = false;
  try {
    const stored = JSON.parse(fs.readFileSync(cachePath, 'utf8')) as { version: string; ledger: LedgerFile };
    if (stored.version === version) {
      ledger = stored.ledger;
      cached = true;
    }
  } catch {
    /* no cache yet */
  }

  const stats: LedgerStats = { ran: false, cached, entries: 0, confirmed: 0, elapsedMs: 0, interpreter: path.basename(analysisInterpreter()) };
  if (!ledger) {
    try {
      ledger = await runInference(input.repoDir, settings.file, input.timeoutMs ?? Number(process.env.SPECTRA_LEDGER_TIMEOUT_MS || 180_000));
      stats.ran = true;
      try {
        fs.writeFileSync(cachePath, JSON.stringify({ version, ledger }));
      } catch {
        /* the cache is a convenience */
      }
    } catch (error) {
      stats.error = error instanceof Error ? error.message : String(error);
      stats.elapsedMs = Date.now() - started;
      return { confirmed: [], stats };
    }
  }

  stats.entries = ledger.entries.length;
  await upsertEntries(input.tenantId, input.projectId, ledger.entries, version);
  const confirmed = await confirmedEntries(input.tenantId, input.projectId, version);
  stats.confirmed = confirmed.length;
  stats.elapsedMs = Date.now() - started;
  return { confirmed, stats };
}

/** Keep the table in step with the inference. A row's status is a person's decision and is never touched here. */
async function upsertEntries(tenantId: string, projectId: string, entries: LedgerEntry[], version: string): Promise<void> {
  if (!entries.length) return;
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO sanitizer_ledger (id, tenant_id, project_id, fn_hash, name, owner, arity, language, path, line_start, line_end, classes, status, ledger_version, first_seen_at, last_seen_at)
     SELECT x.id, $1::text, $2::text, x.fn_hash, x.name, x.owner, x.arity, x.language, x.path, x.line_start, x.line_end, x.classes, 'inferred', $3::text, $4::text, $4::text
       FROM jsonb_to_recordset($5::jsonb) AS x(id text, fn_hash text, name text, owner text, arity integer, language text, path text, line_start integer, line_end integer, classes jsonb)
     ON CONFLICT (tenant_id, project_id, fn_hash) DO UPDATE SET
       name = EXCLUDED.name, owner = EXCLUDED.owner, arity = EXCLUDED.arity, language = EXCLUDED.language, path = EXCLUDED.path,
       line_start = EXCLUDED.line_start, line_end = EXCLUDED.line_end, classes = EXCLUDED.classes,
       ledger_version = EXCLUDED.ledger_version, last_seen_at = EXCLUDED.last_seen_at`,
    [
      tenantId,
      projectId,
      version,
      now,
      JSON.stringify(
        entries.map((e) => ({
          id: nanoid(),
          fn_hash: e.fnHash,
          name: e.name,
          owner: e.owner,
          arity: e.arity,
          language: e.language,
          path: e.path,
          line_start: e.lineStart,
          line_end: e.lineEnd,
          classes: e.classes,
        }))
      ),
    ]
  );
}

/** The entries a person confirmed, as they stand in the current file set. A changed body is a new hash and needs confirming again. */
export async function confirmedEntries(tenantId: string, projectId: string, version?: string): Promise<ConfirmedSanitizer[]> {
  const rows = await q<{ id: string; fn_hash: string; name: string; owner: string | null; language: string; path: string; line_start: number; line_end: number; classes: Record<string, { score: number }> }>(
    `SELECT id, fn_hash, name, owner, language, path, line_start, line_end, classes
       FROM sanitizer_ledger
      WHERE tenant_id = $1 AND project_id = $2 AND status = 'confirmed' AND ($3::text IS NULL OR ledger_version = $3)
      ORDER BY path, line_start`,
    [tenantId, projectId, version ?? null]
  );
  return rows.map((r) => ({
    id: r.id,
    fnHash: r.fn_hash,
    name: r.name,
    owner: r.owner,
    language: r.language,
    path: r.path,
    lineStart: r.line_start,
    lineEnd: r.line_end,
    classes: Object.fromEntries(Object.entries(r.classes ?? {}).map(([c, v]) => [c, v.score])),
  }));
}

export interface LedgerRow {
  id: string;
  fnHash: string;
  name: string;
  owner: string | null;
  arity: number;
  language: string;
  path: string;
  lineStart: number;
  lineEnd: number;
  classes: Record<string, { score: number; evidence: string[] }>;
  status: 'inferred' | 'confirmed' | 'rejected';
  decidedBy: string | null;
  decidedRole: string | null;
  decidedAt: string | null;
  current: boolean;
  firstSeenAt: string;
  lastSeenAt: string;
}

/** Everything the panel shows for a project, current entries first. */
export async function listLedger(tenantId: string, projectId: string): Promise<LedgerRow[]> {
  const rows = await q<Record<string, unknown>>(
    `SELECT l.*, (l.ledger_version = (SELECT max(ledger_version) FROM sanitizer_ledger m WHERE m.tenant_id = l.tenant_id AND m.project_id = l.project_id AND m.last_seen_at = (SELECT max(last_seen_at) FROM sanitizer_ledger n WHERE n.tenant_id = l.tenant_id AND n.project_id = l.project_id))) AS current
       FROM sanitizer_ledger l WHERE l.tenant_id = $1 AND l.project_id = $2
      ORDER BY current DESC, l.status, l.path, l.line_start`,
    [tenantId, projectId]
  );
  return rows.map((r) => ({
    id: String(r.id),
    fnHash: String(r.fn_hash),
    name: String(r.name),
    owner: (r.owner as string | null) ?? null,
    arity: Number(r.arity),
    language: String(r.language),
    path: String(r.path),
    lineStart: Number(r.line_start),
    lineEnd: Number(r.line_end),
    classes: (r.classes as LedgerRow['classes']) ?? {},
    status: r.status as LedgerRow['status'],
    decidedBy: (r.decided_by as string | null) ?? null,
    decidedRole: (r.decided_role as string | null) ?? null,
    decidedAt: (r.decided_at as string | null) ?? null,
    current: Boolean(r.current),
    firstSeenAt: String(r.first_seen_at),
    lastSeenAt: String(r.last_seen_at),
  }));
}

/** A person's decision on an entry. Confirmed entries act from the next scan; rejected ones never act. */
export async function decideEntry(input: { tenantId: string; id: string; status: 'inferred' | 'confirmed' | 'rejected'; userId: string; role: string }): Promise<LedgerRow | null> {
  const now = new Date().toISOString();
  const updated = await exec(
    `UPDATE sanitizer_ledger SET status = $3, decided_by = $4, decided_role = $5, decided_at = $6 WHERE tenant_id = $1 AND id = $2`,
    [input.tenantId, input.id, input.status, input.userId, input.role, now]
  );
  if (!updated) return null;
  const rows = await q<{ project_id: string }>(`SELECT project_id FROM sanitizer_ledger WHERE tenant_id = $1 AND id = $2`, [input.tenantId, input.id]);
  const all = await listLedger(input.tenantId, rows[0].project_id);
  return all.find((r) => r.id === input.id) ?? null;
}
