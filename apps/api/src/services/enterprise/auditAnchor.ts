/**
 * T-P7-AUD-01 — audit tip hash shape + chain continuity helpers.
 */
import { createHash } from 'node:crypto';

const SHA256_HEX = /^[a-f0-9]{64}$/i;

export function isValidTipHash(tipHash: string): boolean {
  return SHA256_HEX.test(tipHash.trim());
}

/** Hash previous tip + event id into the next tip (deterministic chain step). */
export function nextAuditTipHash(prevTipHash: string, tipId: string): string {
  return createHash('sha256').update(`${prevTipHash.trim().toLowerCase()}|${tipId}`).digest('hex');
}

export function assertAuditAnchorInput(input: {
  tipHash?: string;
  tipId?: string;
  /** When set, tipHash must equal this live tip (optional honesty gate). */
  expectedTipHash?: string | null;
}): {
  ok: boolean;
  error?: string;
  code?: string;
} {
  if (!input.tipId?.trim()) return { ok: false, error: 'tipId required' };
  if (!input.tipHash || !isValidTipHash(input.tipHash)) {
    return { ok: false, error: 'tipHash must be 64 hex chars' };
  }
  if (input.expectedTipHash) {
    const expected = input.expectedTipHash.trim().toLowerCase();
    const got = input.tipHash.trim().toLowerCase();
    if (expected !== got) {
      return {
        ok: false,
        error: 'tipHash does not match latest audit tip',
        code: 'tip_mismatch',
      };
    }
  }
  return { ok: true };
}
