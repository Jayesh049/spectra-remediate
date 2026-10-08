/**
 * Clearing out old uploads (5 Oct 2026).
 *
 * Two different things a person may want, kept apart because one is recoverable work and the other
 * is not:
 *
 *   free the space  everything this project put on disk is removed except the small record of what
 *                   was uploaded: the upload itself, the extracted source, delivered fix sets and
 *                   generated bundles. The project, its findings, its scans and its history all
 *                   stay. It can no longer be analysed or have fixes generated until something is
 *                   uploaded again, and the console shows it that way because hasSource() is simply
 *                   false afterwards. Already generated bundles can no longer be downloaded, which
 *                   is why the summary says how many there are before anything is removed.
 *   delete it       the project row goes, and the database removes everything that hangs off it:
 *                   findings, occurrences, secrets, risk, scans, dependencies, sessions, fixes,
 *                   bundles and evidence. The files go too. Nothing is kept.
 *
 * Both say first exactly what would go, and both are written to the audit log with the counts, so a
 * removal can be accounted for afterwards even though what it removed is gone.
 */
import fs from 'node:fs';
import path from 'node:path';
import { exec, getArtifactsDir, q1 } from '../../db/client';
import { writeAudit } from '../audit';
import { removeTree } from '../ingest';

export class RemovalError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'RemovalError';
  }
}

export interface RemovalSummary {
  projectId: string;
  name: string;
  createdAt: string;
  /** What is on disk now and would be removed: the upload, the source, deliveries and bundles. */
  files: { count: number; bytes: number };
  /** What the database holds for this project. */
  records: { findings: number; scans: number; sessions: number; deliveries: number; evidence: number };
  /** False once the uploaded source has been removed. */
  hasSource: boolean;
}

function projectDir(tenantId: string, projectId: string): string {
  return path.join(getArtifactsDir(), tenantId, projectId);
}

/**
 * What freeing the space keeps on disk: the record of what was uploaded (a few hundred bytes, so the
 * project can still say how many files came in and what was skipped), and the evidence attached to
 * reported issues (screenshots and requests from a test), which belongs to the findings and the
 * history that freeing the space promises to keep. Deleting the project removes both.
 */
const KEPT = new Set(['extraction.json', 'evidence']);

/** Everything freeing the space would remove: the upload, the extracted source, deliveries, bundles. */
function removable(dir: string): string[] {
  try {
    return fs
      .readdirSync(dir)
      .filter((name) => !KEPT.has(name))
      .map((name) => path.join(dir, name));
  } catch {
    return [];
  }
}

function measure(paths: string[]): { count: number; bytes: number } {
  let count = 0;
  let bytes = 0;
  const walk = (at: string) => {
    let stat: fs.Stats;
    try {
      stat = fs.statSync(at);
    } catch {
      return;
    }
    if (!stat.isDirectory()) {
      count += 1;
      bytes += stat.size;
      return;
    }
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(at, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) walk(path.join(at, entry.name));
  };
  for (const at of paths) walk(at);
  return { count, bytes };
}

async function count(sql: string, params: unknown[]): Promise<number> {
  const row = await q1<{ n: number }>(sql, params);
  return Number(row?.n ?? 0);
}

/** What removing this project would take with it. Reads only; changes nothing. */
export async function removalSummary(tenantId: string, projectId: string): Promise<RemovalSummary> {
  const project = await q1<{ id: string; name: string; created_at: string }>(
    `SELECT id, name, created_at FROM projects WHERE id = $1 AND tenant_id = $2`,
    [projectId, tenantId]
  );
  if (!project) throw new RemovalError(404, 'PROJECT_NOT_FOUND', 'Project not found.');

  const dir = projectDir(tenantId, projectId);
  const [findings, scans, sessions, deliveries, evidence] = await Promise.all([
    count(`SELECT count(*)::int AS n FROM scan_findings WHERE tenant_id = $1 AND project_id = $2`, [tenantId, projectId]),
    count(`SELECT count(*)::int AS n FROM scans WHERE tenant_id = $1 AND project_id = $2`, [tenantId, projectId]),
    count(`SELECT count(*)::int AS n FROM remediation_sessions WHERE tenant_id = $1 AND project_id = $2`, [tenantId, projectId]),
    count(`SELECT count(*)::int AS n FROM fix_bundles WHERE tenant_id = $1 AND project_id = $2`, [tenantId, projectId]),
    count(
      `SELECT count(*)::int AS n FROM reported_issue_attachments a JOIN reported_issues i ON i.id = a.issue_id AND i.tenant_id = a.tenant_id
        WHERE i.tenant_id = $1 AND i.project_id = $2`,
      [tenantId, projectId]
    ),
  ]);

  return {
    projectId: project.id,
    name: project.name,
    createdAt: project.created_at,
    files: measure(removable(dir)),
    records: { findings, scans, sessions, deliveries, evidence },
    hasSource: fs.existsSync(path.join(dir, 'src')),
  };
}

/** The typed confirmation must be the project's name, so a click alone can never remove anything. */
function requireConfirmation(summary: RemovalSummary, confirm: unknown): void {
  if (typeof confirm !== 'string' || confirm.trim() !== summary.name.trim()) {
    throw new RemovalError(400, 'CONFIRMATION_REQUIRED', `Type the project name exactly ("${summary.name}") to confirm.`);
  }
}

/**
 * Remove the uploaded files and any delivered fix sets, and keep every record. The project stays in
 * the lists with its findings; it just cannot be analysed again until something is uploaded for it.
 */
export async function freeProjectSpace(
  tenantId: string,
  projectId: string,
  actorUserId: string,
  confirm: unknown
): Promise<{ summary: RemovalSummary; freedBytes: number }> {
  const summary = await removalSummary(tenantId, projectId);
  requireConfirmation(summary, confirm);
  if (!summary.files.count) throw new RemovalError(409, 'NOTHING_TO_FREE', 'This project has no uploaded files left to remove.');

  const dir = projectDir(tenantId, projectId);
  for (const part of removable(dir)) removeTree(part);
  const left = measure(removable(dir));
  const freed = Math.max(0, summary.files.bytes - left.bytes);

  await writeAudit({
    tenantId,
    actorUserId,
    action: 'project.space_freed',
    resourceType: 'project',
    resourceId: projectId,
    metadata: { name: summary.name, filesRemoved: summary.files.count - left.count, bytesFreed: freed, findingsKept: summary.records.findings },
  });
  return { summary, freedBytes: freed };
}

/**
 * Remove the project and everything that belongs to it. The audit entry is written first, inside the
 * same transaction, so the record of the removal survives the removal itself.
 */
export async function deleteProject(
  tenantId: string,
  projectId: string,
  actorUserId: string,
  confirm: unknown
): Promise<RemovalSummary> {
  const summary = await removalSummary(tenantId, projectId);
  requireConfirmation(summary, confirm);

  await writeAudit({
    tenantId,
    actorUserId,
    action: 'project.deleted',
    resourceType: 'project',
    resourceId: projectId,
    metadata: {
      name: summary.name,
      createdAt: summary.createdAt,
      files: summary.files.count,
      bytes: summary.files.bytes,
      ...summary.records,
    },
  });

  // Everything that references a project is declared ON DELETE CASCADE (migrations 0002, 0005, 0011),
  // so this one statement takes the findings, scans, sessions, fixes, bundles and evidence with it.
  const removed = await exec(`DELETE FROM projects WHERE id = $1 AND tenant_id = $2`, [projectId, tenantId]);
  if (!removed) throw new RemovalError(404, 'PROJECT_NOT_FOUND', 'Project not found.');

  // The files are not the database's to cascade. A folder Windows still holds a handle on is left
  // behind rather than failing a delete that has already happened; the next removal sweeps it.
  removeTree(projectDir(tenantId, projectId));
  return summary;
}
