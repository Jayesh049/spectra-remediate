/**
 * SLA alert sweep (Phase 2 Slice D, WP-2.8).
 *
 * Finds open/confirmed findings whose risk bucket age exceeds sla_policy days,
 * and inserts idempotent rows into sla_alert_deliveries (UNIQUE tenant+finding+threshold).
 */
import { randomUUID } from 'node:crypto';
import { exec, q } from '../../db/client';
import { getSlaPolicy } from './store';

const MS_PER_DAY = 24 * 60 * 60 * 1000;

export interface SlaSweepResult {
  checked: number;
  inserted: number;
  thresholds: Array<{ findingId: string; threshold: string }>;
}

function daysSince(iso: string, now: Date): number {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return 0;
  return (now.getTime() - t) / MS_PER_DAY;
}

function thresholdForBucket(
  bucket: string,
  ageDays: number,
  policy: {
    actDays: number;
    attendDays: number;
    trackStarDays: number | null;
    trackDays: number | null;
  },
): string | null {
  if (bucket === 'act' && ageDays >= policy.actDays) return 'act';
  if (bucket === 'attend' && ageDays >= policy.attendDays) return 'attend';
  if (bucket === 'track_star' && policy.trackStarDays != null && ageDays >= policy.trackStarDays) {
    return 'track_star';
  }
  if (bucket === 'track' && policy.trackDays != null && ageDays >= policy.trackDays) {
    return 'track';
  }
  return null;
}

export async function runSlaSweep(tenantId: string, now = new Date()): Promise<SlaSweepResult> {
  const row = await getSlaPolicy(tenantId);
  const policy = {
    actDays: Number(row?.act_days ?? 7),
    attendDays: Number(row?.attend_days ?? 30),
    trackStarDays: row?.track_star_days == null ? null : Number(row.track_star_days),
    trackDays: row?.track_days == null ? null : Number(row.track_days),
  };

  const findings = await q<{
    finding_id: string;
    bucket: string;
    bucket_since: string;
  }>(
    `SELECT f.id AS finding_id, fr.bucket, fr.bucket_since
       FROM scan_findings f
       JOIN finding_risk fr
         ON fr.tenant_id = f.tenant_id AND fr.finding_id = f.id
      WHERE f.tenant_id = $1
        AND f.status IN ('open', 'confirmed')`,
    [tenantId],
  );

  const deliveredAt = now.toISOString();
  const thresholds: Array<{ findingId: string; threshold: string }> = [];
  let inserted = 0;

  for (const f of findings) {
    const age = daysSince(String(f.bucket_since), now);
    const threshold = thresholdForBucket(String(f.bucket), age, policy);
    if (!threshold) continue;

    const id = randomUUID();
    const rowCount = await exec(
      `INSERT INTO sla_alert_deliveries (id, tenant_id, finding_id, threshold, delivered_at)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (tenant_id, finding_id, threshold) DO NOTHING`,
      [id, tenantId, f.finding_id, threshold, deliveredAt],
    );
    if (rowCount > 0) inserted += 1;
    thresholds.push({ findingId: String(f.finding_id), threshold });
  }

  return { checked: findings.length, inserted, thresholds };
}
