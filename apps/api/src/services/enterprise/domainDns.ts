/**
 * DNS TXT domain verification (Phase 7). Production uses real TXT lookup;
 * `SPECTRA_DNS_VERIFY_DOUBLE=1` is an honest test double that skips DNS (document in ops runbooks).
 */
import { promises as dns } from 'node:dns';
import { exec, q1 } from '../../db/client';
import { randomBytes } from 'node:crypto';

const TXT_PREFIX = 'spectra-verify=';

export function dnsVerifyDoubleEnabled(): boolean {
  return process.env.SPECTRA_DNS_VERIFY_DOUBLE === '1';
}

export async function lookupTxtRecords(host: string): Promise<string[]> {
  const records = await dns.resolveTxt(host);
  return records.map((parts) => parts.join(''));
}

export async function txtProvesOwnership(domain: string, token: string): Promise<boolean> {
  if (dnsVerifyDoubleEnabled()) return true;
  const host = `_spectra-verify.${domain}`;
  try {
    const txts = await lookupTxtRecords(host);
    const want = `${TXT_PREFIX}${token}`;
    return txts.some((line) => line.includes(want) || line.trim() === token);
  } catch {
    return false;
  }
}

export async function verifyTenantDomainDns(input: {
  tenantId: string;
  domain: string;
}): Promise<{ ok: boolean; verifiedAt?: string; reason?: string }> {
  const row = await q1<{ txt_token: string; verified_at: string | null }>(
    `SELECT txt_token, verified_at FROM verified_domains WHERE tenant_id = $1 AND lower(domain) = lower($2)`,
    [input.tenantId, input.domain],
  );
  if (!row) return { ok: false, reason: 'domain_not_found' };
  if (row.verified_at) return { ok: true, verifiedAt: row.verified_at };

  const ok = await txtProvesOwnership(input.domain.toLowerCase(), row.txt_token);
  if (!ok) return { ok: false, reason: 'txt_mismatch' };

  const now = new Date().toISOString();
  await exec(
    `UPDATE verified_domains SET verified_at = $3 WHERE tenant_id = $1 AND lower(domain) = lower($2)`,
    [input.tenantId, input.domain, now],
  );
  return { ok: true, verifiedAt: now };
}

export function mintDomainTxtToken(): string {
  return randomBytes(16).toString('hex');
}

export function domainTxtInstruction(domain: string, token: string): {
  host: string;
  value: string;
} {
  return {
    host: `_spectra-verify.${domain}`,
    value: `${TXT_PREFIX}${token}`,
  };
}