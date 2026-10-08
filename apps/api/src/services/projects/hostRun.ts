/**
 * Whether SPECTRA may run a project's Windows application on this computer, under IIS Express
 * (5 Oct 2026). Off until an owner or admin turns it on for that project; who did and when is kept,
 * and both turning it on and off are written to the audit log.
 */
import { exec, q1 } from '../../db/client';
import { writeAudit } from '../audit';

export interface HostRunSetting {
  allowed: boolean;
  allowedBy: string | null;
  allowedAt: string | null;
}

export async function hostRunSetting(tenantId: string, projectId: string): Promise<HostRunSetting> {
  const row = await q1<{ allowed_by: string; allowed_at: string }>(`SELECT allowed_by, allowed_at FROM project_host_run WHERE tenant_id = $1 AND project_id = $2`, [tenantId, projectId]);
  return row ? { allowed: true, allowedBy: row.allowed_by, allowedAt: row.allowed_at } : { allowed: false, allowedBy: null, allowedAt: null };
}

export async function setHostRun(tenantId: string, projectId: string, actorUserId: string, allow: boolean): Promise<HostRunSetting> {
  if (allow) {
    await exec(
      `INSERT INTO project_host_run (tenant_id, project_id, allowed_by, allowed_at) VALUES ($1, $2, $3, $4)
       ON CONFLICT (tenant_id, project_id) DO NOTHING`,
      [tenantId, projectId, actorUserId, new Date().toISOString()]
    );
  } else {
    await exec(`DELETE FROM project_host_run WHERE tenant_id = $1 AND project_id = $2`, [tenantId, projectId]);
  }
  await writeAudit({ tenantId, actorUserId, action: allow ? 'project.host_run_allowed' : 'project.host_run_revoked', resourceType: 'project', resourceId: projectId });
  return hostRunSetting(tenantId, projectId);
}
