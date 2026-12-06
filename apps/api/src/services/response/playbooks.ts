/**
 * Response playbooks (Phase 6): kill_switch blocks LIVE apply; dry-run preview remains allowed.
 */
import { q1 } from '../../db/client';

export async function killSwitchEnabled(tenantId: string): Promise<boolean> {
  const row = await q1<{ kill_switch: boolean }>(
    `SELECT kill_switch FROM response_settings WHERE tenant_id = $1`,
    [tenantId],
  );
  return row?.kill_switch === true;
}

/** Live plan/apply only — dry-run must still preview under kill (blueprint). */
export async function assertLivePlaybooksAllowed(tenantId: string): Promise<void> {
  if (await killSwitchEnabled(tenantId)) {
    throw Object.assign(
      new Error('response kill_switch is on for this tenant; live playbook execution is blocked'),
      { status: 400, code: 'kill_switch' },
    );
  }
}

/** @deprecated Prefer assertLivePlaybooksAllowed; kept for callers that meant live-only. */
export async function assertPlaybooksAllowed(tenantId: string): Promise<void> {
  await assertLivePlaybooksAllowed(tenantId);
}
