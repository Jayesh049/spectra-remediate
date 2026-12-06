/**
 * Reachability of each dependency finding's vulnerable symbols, recorded per scan (Phase 2, WP-2.2).
 *
 * Behind ALG_REACH_ENABLED (default off): with the flag off this module does nothing, and no scan
 * result changes. With it on:
 *   - a malicious package is skipped (its risk is set by the malicious override, not by reachability);
 *   - a package that is not PyPI, or an advisory with no known vulnerable symbols, is `unknown`, with a note;
 *   - the rest go to the sidecar in one request per scan, with the project's Python source;
 *   - any failure of that request makes every one of them `unknown`, never `not_reachable`.
 *
 * Answers are cached in memory by the content they were computed from (the Python files and the
 * queries, under the engine version), so rescanning the same code does not call the sidecar again.
 */
import crypto from 'node:crypto';
import { exec, q } from '../../db/client';
import { normalisePackage } from '../feeds/importNames';
import type { NormalisedFinding } from '../scan/store';
import {
  callReach,
  REACH_ENGINE_VERSION,
  ReachUnavailable,
  type ReachAnswer,
  type ReachFile,
  type ReachLocation,
  type ReachQuery,
  type ReachStatus,
} from './client';

export const MAX_PY_FILES = 5000;
export const MAX_PY_FILE_CHARS = 1_000_000;
export const MAX_PY_TOTAL_CHARS = 30_000_000;
const CACHE_LIMIT = 64;
const ROW_BATCH = 500;

/** The flag, read fresh each time, the way the other algorithm flags are read. */
export function reachEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.ALG_REACH_ENABLED === 'true';
}

export interface ReachStats {
  assessed: number;
  byStatus: Record<ReachStatus, number>;
  /** Malicious packages, which are not sent for a reachability answer. */
  skippedMalicious: number;
  /** Where the answers came from: the sidecar, the in-memory cache, or nothing to ask. */
  source: 'sidecar' | 'cache' | 'none';
  /** Set when the sidecar gave no answer and every question it was asked is unknown. */
  unavailable?: string;
}

export interface AssessInput {
  tenantId: string;
  projectId: string;
  scanId: string;
  findings: readonly NormalisedFinding[];
  files: Readonly<Record<string, string>>;
}

interface DependencyInfo {
  advisoryId: string;
  package: string;
  ecosystem: string;
  malicious: boolean;
}

interface Row {
  findingId: string;
  status: ReachStatus;
  approximate: boolean;
  path: string[];
  locations: ReachLocation[];
  note: string;
}

function unknownAnswer(id: string, note: string): ReachAnswer {
  return { id, status: 'unknown', path: [], approximate: false, note, locations: [] };
}

const cache = new Map<string, ReachAnswer[]>();

/** The same rule the sidecar applies, so a path it would refuse never reaches it and sinks the whole request. */
export function reachablePath(p: string): boolean {
  if (!p || p.length > 500 || p.includes('\\') || p.startsWith('/') || /^[A-Za-z]:/.test(p)) return false;
  const parts = p.split('/');
  return !parts.some((part) => part === '' || part === '.' || part === '..') && p.endsWith('.py');
}

export function pythonFilesOf(files: Readonly<Record<string, string>>): { files: ReachFile[]; reason: string | null } {
  const out: ReachFile[] = [];
  let total = 0;
  for (const [path, content] of Object.entries(files)) {
    if (!reachablePath(path)) continue;
    if (content.length > MAX_PY_FILE_CHARS) return { files: [], reason: `${path} is larger than the reachability limit` };
    total += content.length;
    out.push({ path, content });
  }
  if (out.length > MAX_PY_FILES) return { files: [], reason: 'the project has more Python files than the reachability limit' };
  if (total > MAX_PY_TOTAL_CHARS) return { files: [], reason: 'the project is larger than the reachability limit' };
  out.sort((a, b) => a.path.localeCompare(b.path));
  return { files: out, reason: null };
}

function dependencyInfo(f: NormalisedFinding): DependencyInfo | null {
  const extra = f.extra ?? {};
  const { advisoryId, package: pkg, ecosystem, malicious } = extra as Record<string, unknown>;
  if (typeof advisoryId !== 'string' || typeof pkg !== 'string' || typeof ecosystem !== 'string') return null;
  return { advisoryId, package: pkg, ecosystem, malicious: malicious === true };
}

function cacheKey(files: readonly ReachFile[], queries: readonly ReachQuery[]): string {
  const h = crypto.createHash('sha256');
  h.update(REACH_ENGINE_VERSION).update('\0');
  // Paths sorted so the same tree always hashes the same regardless of Map/Object insert order.
  for (const f of [...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))) {
    h.update(f.path).update('\0').update(f.content).update('\0');
  }
  const ordered = [...queries]
    .map((q) => ({ id: q.id, symbols: [...q.symbols].sort() }))
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  h.update(JSON.stringify(ordered));
  return h.digest('hex');
}

/** Answers for the queries: from the cache when the same code was asked before, else from the sidecar. */
async function answersFor(files: ReachFile[], queries: ReachQuery[]): Promise<{ answers: ReachAnswer[]; source: 'sidecar' | 'cache'; unavailable?: string }> {
  const key = cacheKey(files, queries);
  const hit = cache.get(key);
  if (hit) return { answers: hit, source: 'cache' };
  try {
    const answers = await callReach(files, queries);
    const complete =
      answers.length === queries.length &&
      answers.every((a) => a.note !== 'the reachability service gave no answer for this finding');
    if (complete) {
      cache.delete(key);
      cache.set(key, answers);
      while (cache.size > CACHE_LIMIT) cache.delete(cache.keys().next().value as string);
    }
    return { answers, source: 'sidecar' };
  } catch (error) {
    const reason = error instanceof ReachUnavailable ? error.message : 'the reachability check failed';
    return { answers: queries.map((q) => unknownAnswer(q.id, reason)), source: 'sidecar', unavailable: reason };
  }
}

async function writeRows(tenantId: string, scanId: string, rows: Row[]): Promise<void> {
  const computedAt = new Date().toISOString();
  for (let i = 0; i < rows.length; i += ROW_BATCH) {
    const batch = rows.slice(i, i + ROW_BATCH);
    await exec(
      `INSERT INTO reachability_result (tenant_id, finding_id, scan_id, status, approximate, path, locations, note, engine_version, computed_at)
       SELECT $1, r.finding_id, $2, r.status, r.approximate, r.path, r.locations, r.note, $3, $4
         FROM jsonb_to_recordset($5::jsonb) AS r(finding_id text, status text, approximate boolean, path jsonb, locations jsonb, note text)
       ON CONFLICT (tenant_id, finding_id, scan_id) DO UPDATE
          SET status = excluded.status, approximate = excluded.approximate, path = excluded.path,
              locations = excluded.locations, note = excluded.note, engine_version = excluded.engine_version,
              computed_at = excluded.computed_at`,
      [
        tenantId,
        scanId,
        REACH_ENGINE_VERSION,
        computedAt,
        JSON.stringify(
          batch.map((r) => ({ finding_id: r.findingId, status: r.status, approximate: r.approximate, path: r.path, locations: r.locations, note: r.note }))
        ),
      ]
    );
  }
}

export async function assessReachability(input: AssessInput): Promise<ReachStats> {
  const stats: ReachStats = { assessed: 0, byStatus: { reachable: 0, unknown: 0, not_reachable: 0 }, skippedMalicious: 0, source: 'none' };
  const infos = input.findings
    .filter((f) => f.kind === 'dependency')
    .map((f) => ({ fingerprint: f.fingerprint, info: dependencyInfo(f) }))
    .filter((x): x is { fingerprint: string; info: DependencyInfo } => x.info !== null);
  const malicious = infos.filter((x) => x.info.malicious);
  stats.skippedMalicious = malicious.length;
  const candidates = infos.filter((x) => !x.info.malicious);
  if (!candidates.length) return stats;

  const fingerprints = candidates.map((x) => x.fingerprint);
  const ids = new Map((await q<{ id: string; fingerprint: string }>(`SELECT id, fingerprint FROM scan_findings WHERE tenant_id = $1 AND project_id = $2 AND fingerprint = ANY($3::text[])`, [input.tenantId, input.projectId, fingerprints])).map((r) => [r.fingerprint, r.id]));

  const advisoryIds = [...new Set(candidates.map((x) => x.info.advisoryId))];
  const symbolRows = advisoryIds.length
    ? await q<{ advisory_id: string; package: string; symbol: string }>(
        `WITH requested AS (
           SELECT a.id AS target_id, a.aliases
             FROM advisory a
            WHERE a.id = ANY($1::text[])
         ),
         matched AS (
           SELECT r.target_id AS advisory_id, vs.package, vs.symbol
             FROM requested r
             JOIN vulnerable_symbol vs
               ON vs.ecosystem = 'PyPI'
              AND vs.advisory_id = r.target_id
           UNION
           SELECT r.target_id AS advisory_id, vs.package, vs.symbol
             FROM requested r
             JOIN advisory a2
               ON a2.id = ANY(r.aliases) OR a2.aliases && r.aliases
             JOIN vulnerable_symbol vs
               ON vs.ecosystem = 'PyPI'
              AND vs.advisory_id = a2.id
           UNION
           SELECT u.id AS advisory_id, vs.package, vs.symbol
             FROM unnest($1::text[]) AS u(id)
             JOIN vulnerable_symbol vs
               ON vs.ecosystem = 'PyPI'
              AND vs.advisory_id = u.id
         )
         SELECT advisory_id, package, symbol FROM matched`,
        [advisoryIds]
      )
    : [];
  const symbolsBy = new Map<string, Set<string>>();
  for (const r of symbolRows) {
    const key = `${r.advisory_id}|${normalisePackage('PyPI', r.package)}`;
    const set = symbolsBy.get(key) ?? new Set<string>();
    set.add(r.symbol);
    symbolsBy.set(key, set);
  }

  const rows: Row[] = [];
  const queries: ReachQuery[] = [];
  const findingFor = new Map<string, string>();
  for (const { fingerprint, info } of candidates) {
    const findingId = ids.get(fingerprint);
    if (!findingId) continue;
    const unknown = (note: string) => rows.push({ findingId, status: 'unknown', approximate: false, path: [], locations: [], note });
    if (info.ecosystem !== 'PyPI') {
      unknown('reachability covers Python (PyPI) packages in this release; this package is not analysed');
      continue;
    }
    const symbols = [...(symbolsBy.get(`${info.advisoryId}|${normalisePackage('PyPI', info.package)}`) ?? [])].sort();
    if (!symbols.length) {
      unknown('no vulnerable functions are known for this advisory, so reachability cannot be checked');
      continue;
    }
    queries.push({ id: fingerprint, symbols });
    findingFor.set(fingerprint, findingId);
  }

  if (queries.length) {
    const py = pythonFilesOf(input.files);
    let answers: ReachAnswer[];
    if (py.reason) {
      answers = queries.map((x) => unknownAnswer(x.id, py.reason!));
    } else if (!py.files.length) {
      answers = queries.map((x) => unknownAnswer(x.id, 'no Python source in the scanned files to check'));
    } else {
      const got = await answersFor(py.files, queries);
      answers = got.answers;
      stats.source = got.source;
      if (got.unavailable) stats.unavailable = got.unavailable;
    }
    for (const a of answers) {
      const findingId = findingFor.get(a.id);
      if (!findingId) continue;
      rows.push({ findingId, status: a.status, approximate: a.approximate, path: a.path, locations: a.locations, note: a.note });
    }
  }

  await writeRows(input.tenantId, input.scanId, rows);
  for (const r of rows) stats.byStatus[r.status] += 1;
  stats.assessed = rows.length;
  return stats;
}

/** Test seam: forget the cache so a test sees the sidecar again. */
export function clearReachCache(): void {
  cache.clear();
}
