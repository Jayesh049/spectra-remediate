/**
 * T-P7-WORM-STUB — production WORM tip-anchor schedule honesty.
 * Eng proves verify hooks; cron/vault placement remains ops. Never claims durable WORM.
 */

export type WormScheduleStatus =
  | 'not_configured'
  | 'env_cron_hint_only'
  | 'ops_pending';

export type WormScheduleStub = {
  id: 'T-P7-WORM-STUB';
  status: WormScheduleStatus;
  cronHint: string | null;
  vaultHint: string | null;
  partnerExitClaim: false;
  note: string;
};

/** Keys-only env presence — never means tips are on WORM media. */
export function wormScheduleStub(): WormScheduleStub {
  const cronHint = (process.env.SPECTRA_WORM_CRON || '').trim() || null;
  const vaultHint = (process.env.SPECTRA_WORM_VAULT_URI || '').trim() || null;
  let status: WormScheduleStatus = 'not_configured';
  if (cronHint || vaultHint) status = 'env_cron_hint_only';
  // Explicit ops flag without claiming success
  if ((process.env.SPECTRA_WORM_OPS_PENDING || '').toLowerCase() === '1') {
    status = 'ops_pending';
  }
  return {
    id: 'T-P7-WORM-STUB',
    status,
    cronHint,
    vaultHint,
    partnerExitClaim: false,
    note:
      'Eng AUD verify hooks ≠ production WORM schedule. Cron/vault placement remains ops; see docs/ops/worm-audit-anchors-runbook.md.',
  };
}
