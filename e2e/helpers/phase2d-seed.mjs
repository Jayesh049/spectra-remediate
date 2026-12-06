/**
 * Minimal project + finding for Phase 2D inject-api e2e walks.
 */
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export async function seedPhase2DFinding(tenant, apiRoot) {
  const pg = await import(pathToFileURL(path.join(apiRoot, 'src', 'db', 'pg.ts')).href);
  const projectId = `p-p2d-${randomUUID().slice(0, 8)}`;
  const findingId = randomUUID();
  const scanId = randomUUID();
  const now = new Date().toISOString();

  await pg.withTenant(tenant.tenantId, tenant.userId, async () => {
    await pg.exec(
      `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, original_artifact_key, created_at, updated_at)
       VALUES ($1, $2, 'phase2d e2e', 'upload', 'folder_bundle', 'node', 'react', $3, $4, $4)`,
      [projectId, tenant.tenantId, `${tenant.tenantId}/${projectId}/original.zip`, now],
    );
    await pg.exec(
      `INSERT INTO scans (id, tenant_id, project_id, commit_sha, trigger, status, is_default_branch, created_at, finished_at)
       VALUES ($1, $2, $3, '0000000', 'manual', 'completed', 0, $4, $4)`,
      [scanId, tenant.tenantId, projectId, now],
    );
    await pg.exec(
      `INSERT INTO scan_findings
         (id, tenant_id, project_id, fingerprint, kind, rule_id, title, message, remediation,
          severity, confidence, status, first_seen_scan, last_seen_scan, first_seen_at, last_seen_at)
       VALUES
         ($1, $2, $3, $4, 'sast', 't.p2d', 'Slice D fixture', '', '',
          'high', 'high', 'open', $5, $5, $6, $6)`,
      [findingId, tenant.tenantId, projectId, `fp-${findingId}`, scanId, now],
    );
  });

  return { projectId, findingId, scanId };
}