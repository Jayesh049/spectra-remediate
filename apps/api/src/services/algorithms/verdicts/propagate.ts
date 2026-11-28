/**
 * Signatures at scan time, and the suggestions that follow from them (04 VERDICT-MEMORY, P2).
 *
 * Runs in the scan's post-enrich hook, before risk is scored. Every taint finding of the scan gets
 * its signature stored (one row per finding, refreshed each scan). Then each open finding is
 * matched against the verdicts of its project: the same signature is an exact match, one of the
 * same rule within the near threshold is a near match. A signature with a counter-signature is
 * never matched. The strongest match becomes the finding's one suggestion, with the blueprint's
 * weight:
 *
 *   base(reason class) × 2^(−age in days / half-life) × min(1, count / countForFullWeight) × (near ? nearFactor : 1)
 *
 * A suggestion at or over the adjust threshold, from a verdict other than confirmed, moves the
 * score (risk/verdictAdjust.ts). Suggestions that were applied or disagreed with stay as they are;
 * one that no longer matches anything is removed. The batch is in the audit chain.
 */
import { exec, q } from '../../../db/pg';
import { writeAudit } from '../../audit';
import type { FingerprintedRawFinding } from '../../../analyzers/types';
import { loadVerdictMemorySettings, type VerdictMemorySettings } from '../settings';
import { jaccard } from './minhash';
import { signatureOf, type Signature, type SignatureParts } from './signature';

export interface PropagateInput {
  tenantId: string;
  projectId: string;
  scanId: string;
  actorUserId?: string | null;
  rawSast: readonly FingerprintedRawFinding[];
  files: Readonly<Record<string, string>>;
  now?: Date;
}

export interface PropagateStats {
  signatures: number;
  suggested: number;
  exact: number;
  near: number;
  removed: number;
  settings: string;
}

type Verdict = {
  id: string;
  sig_hash: string;
  minhash: number[];
  parts: SignatureParts;
  status: 'confirmed' | 'false_positive' | 'accepted_risk';
  reason_class: string | null;
  accepted_until: string | null;
  decided_at: string;
  count: number;
  counter: boolean;
  source_finding_id: string | null;
};

export interface Match {
  verdictId: string;
  kind: 'exact' | 'near';
  weight: number;
  adjusts: boolean;
}

/** The weight of one verdict for one finding, by the blueprint's formula. Pure. */
export function weightOf(verdict: Pick<Verdict, 'status' | 'reason_class' | 'decided_at' | 'count'>, kind: 'exact' | 'near', settings: VerdictMemorySettings, now: Date): number {
  const cls = verdict.status === 'confirmed' ? 'confirmed' : verdict.status === 'accepted_risk' ? 'accepted_risk' : (verdict.reason_class as keyof VerdictMemorySettings['base'] | null) ?? 'false_positive';
  const base = settings.base[cls] ?? settings.base.false_positive;
  const ageDays = Math.max(0, (now.getTime() - new Date(verdict.decided_at).getTime()) / 86_400_000);
  const decay = Math.pow(2, -ageDays / settings.halfLifeDays);
  const count = Math.min(1, Number(verdict.count) / settings.countForFullWeight);
  const weight = base * decay * count * (kind === 'near' ? settings.nearFactor : 1);
  return Math.max(0, Math.min(1, weight));
}

/** The strongest live verdict for a signature, among the project's verdicts. Pure. */
export function bestMatch(signature: Signature, findingId: string, verdicts: readonly Verdict[], settings: VerdictMemorySettings, now: Date): Match | null {
  const countered = new Set(verdicts.filter((v) => v.counter).map((v) => v.sig_hash));
  let best: Match | null = null;
  for (const v of verdicts) {
    if (v.counter || countered.has(v.sig_hash) || v.source_finding_id === findingId) continue;
    if (v.status === 'accepted_risk' && v.accepted_until && new Date(v.accepted_until).getTime() <= now.getTime()) continue;
    let kind: 'exact' | 'near';
    if (v.sig_hash === signature.sigHash) kind = 'exact';
    else if (v.parts.ruleId === signature.parts.ruleId && jaccard(v.minhash, signature.minhash) >= settings.nearJaccard) kind = 'near';
    else continue;
    const weight = weightOf(v, kind, settings, now);
    if (!best || weight > best.weight || (weight === best.weight && kind === 'exact' && best.kind === 'near')) {
      best = { verdictId: v.id, kind, weight, adjusts: v.status !== 'confirmed' && weight >= settings.adjustThreshold };
    }
  }
  return best;
}

export async function propagateVerdicts(input: PropagateInput): Promise<PropagateStats> {
  const settings = loadVerdictMemorySettings();
  const now = input.now ?? new Date();
  const stats: PropagateStats = { signatures: 0, suggested: 0, exact: 0, near: 0, removed: 0, settings: settings.version };

  const signatures = new Map<string, Signature>();
  for (const raw of input.rawSast) {
    if (signatures.has(raw.fingerprint)) continue;
    const signature = signatureOf({ ruleId: raw.ruleId, kind: raw.kind, language: raw.language, location: raw.location, snippet: raw.snippet, trace: raw.trace }, input.files, settings.minhashSize);
    if (signature) signatures.set(raw.fingerprint, signature);
  }
  if (!signatures.size) return stats;

  const rows = await q<{ id: string; fingerprint: string; status: string }>(
    `SELECT id, fingerprint, status FROM scan_findings WHERE tenant_id = $1 AND project_id = $2 AND fingerprint = ANY($3::text[])`,
    [input.tenantId, input.projectId, [...signatures.keys()]]
  );
  const stamp = now.toISOString();
  const batch = rows.map((row) => ({ finding_id: row.id, sig_hash: signatures.get(row.fingerprint)!.sigHash, minhash: signatures.get(row.fingerprint)!.minhash, parts: signatures.get(row.fingerprint)!.parts }));
  for (let i = 0; i < batch.length; i += 500) {
    await exec(
      `INSERT INTO finding_signatures (tenant_id, finding_id, project_id, scan_id, sig_hash, minhash, parts, computed_at)
       SELECT $1, x.finding_id, $2, $3, x.sig_hash, x.minhash, x.parts, $5
         FROM jsonb_to_recordset($4::jsonb) AS x(finding_id text, sig_hash text, minhash integer[], parts jsonb)
       ON CONFLICT (tenant_id, finding_id) DO UPDATE SET
         scan_id = excluded.scan_id, sig_hash = excluded.sig_hash, minhash = excluded.minhash, parts = excluded.parts, computed_at = excluded.computed_at`,
      [input.tenantId, input.projectId, input.scanId, JSON.stringify(batch.slice(i, i + 500)), stamp]
    );
  }
  stats.signatures = batch.length;

  const verdicts = await q<Verdict>(
    `SELECT id, sig_hash, minhash, parts, status, reason_class, accepted_until, decided_at, count, counter, source_finding_id
       FROM verdict_signatures WHERE tenant_id = $1 AND project_id = $2`,
    [input.tenantId, input.projectId]
  );
  const existing = new Map(
    (
      await q<{ finding_id: string; verdict_id: string; applied_at: string | null; disagreed_at: string | null }>(
        `SELECT finding_id, verdict_id, applied_at, disagreed_at FROM verdict_suggestions WHERE tenant_id = $1 AND finding_id = ANY($2::text[])`,
        [input.tenantId, rows.map((r) => r.id)]
      )
    ).map((r) => [r.finding_id, r])
  );

  const upserts: Array<{ finding_id: string; verdict_id: string; kind: 'exact' | 'near'; weight: number; adjusts: boolean }> = [];
  const removals: string[] = [];
  for (const row of rows) {
    const current = existing.get(row.id);
    // A suggestion someone acted on is history for that finding; it is left as it is.
    if (current && (current.applied_at || current.disagreed_at)) continue;
    const match = row.status === 'open' && verdicts.length ? bestMatch(signatures.get(row.fingerprint)!, row.id, verdicts, settings, now) : null;
    if (match) {
      upserts.push({ finding_id: row.id, verdict_id: match.verdictId, kind: match.kind, weight: Number(match.weight.toFixed(4)), adjusts: match.adjusts });
      if (match.kind === 'exact') stats.exact += 1;
      else stats.near += 1;
    } else if (current) {
      removals.push(row.id);
    }
  }

  for (let i = 0; i < upserts.length; i += 500) {
    await exec(
      `INSERT INTO verdict_suggestions (tenant_id, finding_id, verdict_id, kind, weight, adjusts, created_at)
       SELECT $1, x.finding_id, x.verdict_id, x.kind, x.weight, x.adjusts, $3
         FROM jsonb_to_recordset($2::jsonb) AS x(finding_id text, verdict_id text, kind text, weight double precision, adjusts boolean)
       ON CONFLICT (tenant_id, finding_id) DO UPDATE SET
         verdict_id = excluded.verdict_id, kind = excluded.kind, weight = excluded.weight, adjusts = excluded.adjusts,
         created_at = CASE WHEN verdict_suggestions.verdict_id = excluded.verdict_id THEN verdict_suggestions.created_at ELSE excluded.created_at END,
         applied_at = NULL, disagreed_at = NULL`,
      [input.tenantId, JSON.stringify(upserts.slice(i, i + 500)), stamp]
    );
  }
  if (removals.length) {
    await exec(`DELETE FROM verdict_suggestions WHERE tenant_id = $1 AND finding_id = ANY($2::text[])`, [input.tenantId, removals]);
  }
  stats.suggested = upserts.length;
  stats.removed = removals.length;

  if (upserts.length || removals.length) {
    await writeAudit({
      tenantId: input.tenantId,
      actorType: 'system',
      actorUserId: input.actorUserId ?? null,
      action: 'verdict.suggested',
      resourceType: 'scan',
      resourceId: input.scanId,
      metadata: {
        projectId: input.projectId,
        suggested: upserts.length,
        exact: stats.exact,
        near: stats.near,
        adjusting: upserts.filter((u) => u.adjusts).length,
        removed: removals.length,
        findingIds: upserts.slice(0, 200).map((u) => u.finding_id),
        settings: settings.version,
      },
    });
  }
  return stats;
}
