/**
 * T-P7-RES-01 — deployment region refuse (lite).
 * When SPECTRA_DEPLOY_REGION (or AISE_REGION) is set and the tenant has a region,
 * a mismatch returns 421 Misdirected Request. Unset env = no refuse (local default).
 */
export function deployRegionFromEnv(env: NodeJS.ProcessEnv = process.env): string | null {
  const raw = (env.SPECTRA_DEPLOY_REGION ?? env.AISE_REGION ?? '').trim();
  return raw ? raw.toLowerCase() : null;
}

export function normalizeRegion(region: string | null | undefined): string | null {
  if (!region) return null;
  const t = region.trim().toLowerCase();
  return t || null;
}

export type ResidencyDecision =
  | { ok: true; enforced: false }
  | { ok: true; enforced: true; deploy: string; tenant: string }
  | { ok: false; code: 'region_mismatch'; deploy: string; tenant: string };

/** Pure decision for tests and authenticate hook. */
export function assessResidency(input: {
  deployRegion: string | null;
  tenantRegion: string | null | undefined;
}): ResidencyDecision {
  const deploy = input.deployRegion;
  const tenant = normalizeRegion(input.tenantRegion);
  if (!deploy) return { ok: true, enforced: false };
  if (!tenant) return { ok: true, enforced: true, deploy, tenant: '' };
  if (tenant !== deploy) {
    return { ok: false, code: 'region_mismatch', deploy, tenant };
  }
  return { ok: true, enforced: true, deploy, tenant };
}
