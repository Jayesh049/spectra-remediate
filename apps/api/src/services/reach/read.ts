/**
 * Reading reachability for the Findings UI (Phase 2, WP-2.3): the latest answer for a finding, and the
 * source of one hop of its path, shown as plain text.
 *
 * The source reader serves only Python files under the project's own uploaded source folder, the same
 * folder the scan read. A path that climbs out of it, a symlink that leaves it, a non-Python file, and a
 * file over the size limit are all refused. Nothing else in the project's files is readable this way.
 */
import fs from 'node:fs';
import path from 'node:path';
import { getArtifactsDir, q, q1 } from '../../db/client';
import { reachablePath, reachEnabled } from './assess';

export const MAX_SOURCE_BYTES = 1_000_000;

export interface StoredReachability {
  status: string;
  approximate: boolean;
  path: string[];
  locations: unknown[];
  note: string;
  engineVersion: string;
  computedAt: string;
  scanId: string;
}

/** The latest answer recorded for a finding, and whether reachability is on at all. */
export async function findingReachability(tenantId: string, findingId: string): Promise<{ enabled: boolean; reachability: StoredReachability | null }> {
  // With the flag off nothing about reachability is shown, even rows left by an earlier flag-on scan.
  if (!reachEnabled()) return { enabled: false, reachability: null };
  const rows = await q<{ status: string; approximate: boolean; path: unknown; locations: unknown; note: string; engine_version: string; computed_at: string; scan_id: string }>(
    `SELECT ra.status, ra.approximate, ra.path, ra.locations, ra.note, ra.engine_version, ra.computed_at, ra.scan_id
       FROM reachability_result ra
      WHERE ra.tenant_id = $1 AND ra.finding_id = $2
      ORDER BY ra.computed_at DESC LIMIT 1`,
    [tenantId, findingId]
  );
  const r = rows[0];
  return {
    enabled: reachEnabled(),
    reachability: r
      ? {
          status: r.status,
          approximate: Boolean(r.approximate),
          path: Array.isArray(r.path) ? (r.path as unknown[]).filter((h): h is string => typeof h === 'string') : [],
          locations: Array.isArray(r.locations) ? r.locations : [],
          note: r.note ?? '',
          engineVersion: r.engine_version,
          computedAt: r.computed_at,
          scanId: r.scan_id,
        }
      : null,
  };
}

export type SourceResult = { ok: true; text: string; bytes: number } | { ok: false; status: number; reason: string };

/** The text of one Python file in a project's uploaded source, or the reason it may not be shown. */
export function readSourceFile(root: string, relPath: string): SourceResult {
  if (!reachablePath(relPath)) return { ok: false, status: 422, reason: 'only Python files inside the project can be shown' };
  const base = path.resolve(root);
  if (!fs.existsSync(base)) return { ok: false, status: 404, reason: 'the scanned source is not available on disk for this project' };
  const full = path.resolve(base, relPath);
  if (!full.startsWith(base + path.sep)) return { ok: false, status: 422, reason: 'the path leaves the project' };
  let real: string;
  let realBase: string;
  try {
    real = fs.realpathSync(full);
    realBase = fs.realpathSync(base);
  } catch {
    return { ok: false, status: 404, reason: 'the file is not in the scanned source' };
  }
  if (!real.startsWith(realBase + path.sep)) return { ok: false, status: 422, reason: 'the path leaves the project' };
  const stat = fs.statSync(real);
  if (!stat.isFile()) return { ok: false, status: 404, reason: 'the file is not in the scanned source' };
  if (stat.size > MAX_SOURCE_BYTES) return { ok: false, status: 413, reason: 'the file is too large to show' };
  return { ok: true, text: fs.readFileSync(real, 'utf8'), bytes: stat.size };
}

/** The uploaded source folder of a project: the folder the scan read (see scan/projectScan.ts). */
export function projectSourceRoot(tenantId: string, projectId: string): string {
  return path.join(getArtifactsDir(), tenantId, projectId, 'src');
}

/** A project's source file, for a tenant that owns the project. */
export async function projectSource(tenantId: string, projectId: string, relPath: string): Promise<SourceResult> {
  // Behind the same flag as everything else reachability: off means the source is not served at all.
  if (!reachEnabled()) return { ok: false, status: 404, reason: 'Not found' };
  const project = await q1<{ id: string }>(`SELECT id FROM projects WHERE tenant_id = $1 AND id = $2`, [tenantId, projectId]);
  if (!project) return { ok: false, status: 404, reason: 'Not found' };
  return readSourceFile(projectSourceRoot(tenantId, projectId), relPath);
}
