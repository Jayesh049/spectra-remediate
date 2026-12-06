/**
 * T-P8-MET stub — monthly metrics pack fingerprint (no MRR values on tenant JWT).
 * Packs are computed by aise_finance offline; eng exposes SHA256 + window only.
 */
import { createHash } from 'node:crypto';

export type MetricsPackMeta = {
  packId: string;
  windowStart: string;
  windowEnd: string;
  sha256: string;
  rowCountClaim: number;
  note: string;
};

/** Deterministic pack id from window — never embeds financial figures. */
export function buildMetricsPackMeta(input: {
  windowStart: string;
  windowEnd: string;
  /** Opaque canonical JSON from finance role — hashed, never returned. */
  canonicalPayload: string;
  rowCountClaim: number;
}): MetricsPackMeta {
  const sha256 = createHash('sha256').update(input.canonicalPayload).digest('hex');
  const packId = `pack-${input.windowStart.slice(0, 7)}-${sha256.slice(0, 12)}`;
  return {
    packId,
    windowStart: input.windowStart,
    windowEnd: input.windowEnd,
    sha256,
    rowCountClaim: input.rowCountClaim,
    note: 'SHA256 of finance-role payload only; product JWT must not receive row data or commercial figures.',
  };
}

export function packsReconcileWithinTolerance(
  packA: MetricsPackMeta,
  packB: MetricsPackMeta,
  maxDeltaRows = 0,
): boolean {
  if (packA.sha256 === packB.sha256) return true;
  return Math.abs(packA.rowCountClaim - packB.rowCountClaim) <= maxDeltaRows;
}
