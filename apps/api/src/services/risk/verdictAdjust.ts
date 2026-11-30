/**
 * A remembered decision, applied to a score (04 VERDICT-MEMORY, WP-A2.5, 22 October 2026).
 *
 * A suggestion that is strong enough (its weight at or over the threshold in
 * data/algorithms/verdict-memory.yaml) moves the finding's bucket: one lower when the remembered
 * decision says the shape is not a problem, capped at Track while an accepted risk lasts. Two
 * rails are checked here, at scoring time, whatever the suggestion says: a known exploited
 * weakness and one a probe confirmed are never moved. The original bucket and the verdict are
 * kept with the score's sources, so a person can see what moved it and put it back.
 */
import { q } from '../../db/pg';
import { bucketOf, type BucketName } from './engine';
import type { FindingRisk, InputSources } from './inputs';

export interface VerdictAdjustment {
  verdictId: string;
  status: 'confirmed' | 'false_positive' | 'accepted_risk';
  reasonClass: string | null;
  kind: 'exact' | 'near';
  weight: number;
  acceptedUntil: string | null;
}

export interface VerdictSource {
  id: string;
  kind: 'exact' | 'near';
  weight: number;
  status: string;
  originalBucket: BucketName;
  effect: 'lowered' | 'capped' | 'kept';
}

const ONE_LOWER: Record<BucketName, BucketName> = { act: 'attend', attend: 'track_star', track_star: 'track', track: 'track' };

const CLASS_LABEL: Record<string, string> = {
  false_positive: 'not a problem',
  mitigated_elsewhere: 'mitigated elsewhere',
  test_code: 'test code',
  accepted_risk: 'accepted for now',
  confirmed: 'confirmed',
};

/** The suggestions that may move a score, for these findings: strong enough, still open, not confirmed verdicts. */
export async function loadVerdictAdjustments(tenantId: string, findingIds: readonly string[]): Promise<Map<string, VerdictAdjustment>> {
  const out = new Map<string, VerdictAdjustment>();
  if (!findingIds.length) return out;
  const rows = await q<{ finding_id: string; verdict_id: string; status: VerdictAdjustment['status']; reason_class: string | null; kind: 'exact' | 'near'; weight: number; accepted_until: string | null }>(
    `SELECT s.finding_id, s.verdict_id, v.status, v.reason_class, s.kind, s.weight, v.accepted_until
       FROM verdict_suggestions s JOIN verdict_signatures v ON v.id = s.verdict_id AND v.tenant_id = s.tenant_id
      WHERE s.tenant_id = $1 AND s.finding_id = ANY($2::text[]) AND s.adjusts AND s.applied_at IS NULL AND s.disagreed_at IS NULL
        AND v.status <> 'confirmed' AND NOT v.counter`,
    [tenantId, findingIds]
  );
  for (const r of rows) {
    out.set(r.finding_id, { verdictId: r.verdict_id, status: r.status, reasonClass: r.reason_class, kind: r.kind, weight: Number(r.weight), acceptedUntil: r.accepted_until });
  }
  return out;
}

/** The risk with the adjustment applied, or with a note saying why it was not. A pure function. */
export function adjustRisk(risk: FindingRisk, adjustment: VerdictAdjustment, now: Date): FindingRisk {
  const label = CLASS_LABEL[adjustment.reasonClass ?? adjustment.status] ?? adjustment.status;
  const how = `${adjustment.kind === 'exact' ? 'the same' : 'a near-identical'} shape, weight ${adjustment.weight.toFixed(2)}`;
  const source: VerdictSource = { id: adjustment.verdictId, kind: adjustment.kind, weight: adjustment.weight, status: adjustment.reasonClass ?? adjustment.status, originalBucket: risk.bucket, effect: 'kept' };
  const withSource = (r: FindingRisk, s: VerdictSource): FindingRisk => ({ ...r, inputs: { ...r.inputs, sources: { ...r.inputs.sources, verdict: s } as InputSources } });

  // A malicious package or a hygiene issue is never moved by a remembered decision: the override already set its bucket.
  if (risk.override === 'malicious' || risk.override === 'hygiene') {
    return withSource({ ...risk, notes: [...risk.notes, `A remembered decision (${label}, ${how}) was not applied: this is a ${risk.override === 'malicious' ? 'malicious package' : 'hygiene issue'}, which a decision never moves.`] }, source);
  }

  if (risk.inputs.kev || risk.inputs.activelyProbed) {
    return withSource({ ...risk, notes: [...risk.notes, `A remembered decision (${label}, ${how}) was not applied: ${risk.inputs.kev ? 'the weakness is known to be exploited' : 'a probe confirmed it'}.`] }, source);
  }

  let bucket: BucketName = risk.bucket;
  let effect: VerdictSource['effect'] = 'kept';
  if (adjustment.status === 'accepted_risk') {
    const until = adjustment.acceptedUntil ? new Date(adjustment.acceptedUntil) : null;
    if (until && !Number.isNaN(until.getTime()) && until.getTime() > now.getTime()) {
      bucket = 'track';
      effect = bucket === risk.bucket ? 'kept' : 'capped';
    }
  } else {
    bucket = ONE_LOWER[risk.bucket];
    effect = bucket === risk.bucket ? 'kept' : 'lowered';
  }
  if (effect === 'kept') return withSource({ ...risk, notes: [...risk.notes, `A remembered decision (${label}, ${how}) changes nothing: the finding is already in ${risk.bucket}.`] }, source);

  return withSource(
    {
      ...risk,
      bucket,
      bucketRank: bucketOf(bucket),
      reasons: [...risk.reasons, `remembered decision: ${label}`],
      notes: [...risk.notes, `${effect === 'lowered' ? 'Moved one bucket down' : 'Capped at Track'} by a remembered decision (${label}, ${how}); it was ${risk.bucket} before.`],
    },
    { ...source, effect }
  );
}
