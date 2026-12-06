/**
 * T-P2-BIL-02 — 90-day active developer meter (entitlement input).
 * Counts distinct user_ids with audit/activity in the window.
 */
import { q1 } from '../../db/client';

export const ACTIVE_DEVELOPER_WINDOW_DAYS = 90;

/** Inclusive lower bound for the T-P2-BIL-02 metering window (UTC ISO timestamp). */
export function activeDeveloperWindowSince(
  asOf = Date.now(),
  windowDays = ACTIVE_DEVELOPER_WINDOW_DAYS,
): string {
  return new Date(asOf - windowDays * 86_400_000).toISOString();
}

export async function countActiveDevelopers(
  tenantId: string,
  asOf = Date.now(),
  windowDays = ACTIVE_DEVELOPER_WINDOW_DAYS,
): Promise<number> {
  const since = activeDeveloperWindowSince(asOf, windowDays);
  const row = await q1<{ c: string | number }>(
    `SELECT COUNT(DISTINCT actor_id)::int AS c
       FROM audit_log
      WHERE tenant_id = $1
        AND actor_type = 'user'
        AND actor_id IS NOT NULL
        AND occurred_at >= $2::timestamptz`,
    [tenantId, since],
  );
  return Number(row?.c ?? 0);
}

export function meteredSeatsRequired(activeDevelopers: number, includedSeats: number): number {
  return Math.max(0, activeDevelopers - includedSeats);
}
