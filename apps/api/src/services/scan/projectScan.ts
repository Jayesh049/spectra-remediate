/**
 * Scanning a project's uploaded source: every text file, not only the code we analyse, so a password
 * in a properties file is found, and what is left out is recorded, not dropped.
 *
 * Moved here from routes/security.ts (28 Sep 2026) so the Security page's "Scan a project" and the
 * Remediate page's analyze step run exactly the same scan. Runs inside the caller's tenant transaction.
 */
import path from 'node:path';
import { getArtifactsDir } from '../../db/client';
import { writeAudit } from '../audit';
import { readExtractionRecord } from '../ingest';
import { readRepository } from './inventory';
import { isGitRepository, readHistory } from './gitHistory';
import { runScan, type ScanRequest, type ScanSummary } from './pipeline';

export interface ProjectScanRequest {
  tenantId: string;
  projectId: string;
  projectName: string;
  actorUserId: string;
  commitSha?: string;
  isDefaultBranch?: boolean;
  withHistory?: boolean;
  /** Passed to the scan so a caller can show which step is running. */
  onProgress?: ScanRequest['onProgress'];
}

/** Scan what was uploaded for a project. Null when there is no source on disk to scan. */
export async function scanUploadedProject(request: ProjectScanRequest): Promise<ScanSummary | null> {
  const repoDir = path.join(getArtifactsDir(), request.tenantId, request.projectId, 'src');
  const { files, inventory } = readRepository(repoDir);
  if (!Object.keys(files).length) return null;

  const history = request.withHistory && isGitRepository(repoDir) ? readHistory(repoDir).inputs : [];

  const summary = await runScan({
    tenantId: request.tenantId,
    projectId: request.projectId,
    projectName: request.projectName,
    commitSha: (request.commitSha ?? '').match(/^[0-9a-f]{7,40}$/) ? request.commitSha! : 'f'.repeat(40),
    trigger: 'manual',
    isDefaultBranch: request.isDefaultBranch !== false,
    files,
    history,
    // Vendored folders were left out when the upload was unpacked; the report still names them.
    skipped: [
      ...inventory.filter((entry) => entry.kind === 'skipped'),
      ...(readExtractionRecord(request.tenantId, request.projectId)?.vendored ?? []).map((folder) => ({
        path: folder,
        bytes: 0,
        kind: 'skipped' as const,
        language: null,
        analysed: false,
        skipReason: 'vendored' as const,
      })),
    ],
    actorUserId: request.actorUserId,
    onProgress: request.onProgress,
  });

  await writeAudit({
    actorUserId: request.actorUserId,
    action: 'scan.completed',
    resourceType: 'scan',
    resourceId: summary.scan.id,
    metadata: { projectId: request.projectId, counts: summary.counts, coverage: summary.stats.coverageSummary },
  });

  return summary;
}
