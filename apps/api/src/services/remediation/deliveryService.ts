import AdmZip from 'adm-zip';
import { nanoid } from 'nanoid';
import { buildChangeSet, type ChangeSet } from './changeSetService';
import { renderChangelogJson, renderChangelogMarkdown } from './changelog';
import { WorkflowError } from './errors';
import type { ProjectRecord, RemediationRepository, SessionRecord } from './repository';
import type { ProjectWorkspace } from './workspace';

export const ARCHIVE_NAME = 'fixed-files.zip';
export const CHANGELOG_NAME = 'CHANGELOG.md';
export const CHANGELOG_JSON_NAME = 'changelog.json';

export interface DeliveryResult {
  deliveryId: string;
  createdAt: string;
  files: Array<{ path: string; additions: number; deletions: number; fixes: number }>;
  /** Number of original files whose sha256 was checked before and after writing. */
  originalsVerified: number;
  changeSet: ChangeSet;
}

const DELIVERY_TTL_MS = 14 * 24 * 3600 * 1000;

/**
 * Writes the fixed files as a separate set, plus a change-log and a ZIP of both.
 *
 * Originals are never opened for writing (the workspace has no method that
 * could), and a sha256 manifest of src/ taken before and after proves it. If
 * the manifests differ, nothing is recorded.
 */
export async function deliverFixes(
  repo: RemediationRepository,
  session: SessionRecord,
  project: ProjectRecord,
  ws: ProjectWorkspace
): Promise<DeliveryResult> {
  const changeSet = await buildChangeSet(repo, session, ws);
  if (!changeSet.files.length) {
    throw new WorkflowError(409, 'NOTHING_TO_DELIVER', 'No finding has a fix to deliver.');
  }

  const manifestBefore = ws.sourceManifest();
  const deliveryId = nanoid(16);
  const createdAt = new Date().toISOString();
  const zip = new AdmZip();

  for (const file of changeSet.files) {
    ws.writeFixedFile(deliveryId, file.path, file.after);
    zip.addFile(file.path, Buffer.from(file.after, 'utf8'));
  }

  const changelogInput = {
    projectName: project.name,
    projectId: project.id,
    deliveryId,
    generatedAt: createdAt,
    approvedBy: await repo.userEmail(session.approvedBy),
    approvedAt: session.approvedAt,
    changeSet,
  };
  const markdown = renderChangelogMarkdown(changelogInput);
  const json = renderChangelogJson(changelogInput);
  ws.writeDeliveryArtifact(deliveryId, CHANGELOG_NAME, markdown);
  ws.writeDeliveryArtifact(deliveryId, CHANGELOG_JSON_NAME, json);
  zip.addFile(CHANGELOG_NAME, Buffer.from(markdown, 'utf8'));
  zip.addFile(CHANGELOG_JSON_NAME, Buffer.from(json, 'utf8'));
  ws.writeDeliveryArtifact(deliveryId, ARCHIVE_NAME, zip.toBuffer());

  const manifestAfter = ws.sourceManifest();
  if (!sameManifest(manifestBefore, manifestAfter)) {
    throw new WorkflowError(500, 'ORIGINALS_MODIFIED', 'Original files changed while the delivery was being written, so it was not recorded.');
  }

  await repo.insertBundle({
    id: deliveryId,
    tenantId: session.tenantId,
    projectId: project.id,
    originalArtifactKey: project.originalArtifactKey ?? '',
    fixedArtifactKey: ws.artifactKey(deliveryId, ARCHIVE_NAME),
    changelogKey: ws.artifactKey(deliveryId, CHANGELOG_NAME),
    filesChanged: changeSet.files.map((f) => ({
      path: f.path,
      findingIds: f.changes.map((c) => c.findingId),
      summary: f.changes.map((c) => c.summary).join(' '),
      unifiedDiff: f.unifiedDiff,
      downloadKey: ws.artifactKey(deliveryId, `fixed/${f.path}`),
    })),
    expiresAt: new Date(Date.now() + DELIVERY_TTL_MS).toISOString(),
    createdAt,
  });
  await repo.markDelivered(
    session.tenantId,
    changeSet.files.flatMap((f) => f.changes.map((c) => c.findingId)),
    deliveryId
  );
  await repo.setDelivered(session.id, deliveryId);

  return {
    deliveryId,
    createdAt,
    files: changeSet.files.map((f) => ({ path: f.path, additions: f.additions, deletions: f.deletions, fixes: f.changes.length })),
    originalsVerified: Object.keys(manifestAfter).length,
    changeSet,
  };
}

function sameManifest(a: Record<string, string>, b: Record<string, string>): boolean {
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every((k) => a[k] === b[k]);
}
