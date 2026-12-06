/**
 * SSO replay cache (Phase 7): reject reused SAML/OIDC nonces.
 */
import { createHash } from 'node:crypto';
import { q1, exec } from '../../db/client';

export function hashNonce(nonce: string): string {
  return createHash('sha256').update(nonce).digest('hex');
}

export async function rememberNonce(tenantId: string, nonce: string, expiresAtIso: string): Promise<boolean> {
  const nonceHash = hashNonce(nonce);
  const existing = await q1(`SELECT nonce_hash FROM sso_replay_cache WHERE nonce_hash = $1`, [nonceHash]);
  if (existing) return false;
  await exec(
    `INSERT INTO sso_replay_cache (nonce_hash, resolved_tenant, seen_at, expires_at) VALUES ($1, $2, $3, $4)`,
    [nonceHash, tenantId, new Date().toISOString(), expiresAtIso],
  );
  return true;
}
