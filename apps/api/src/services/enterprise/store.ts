/**
 * Phase 7 enterprise control plane: sessions, domains, SCIM tokens, teams, runners.
 */
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { exec, q, q1 } from '../../db/client';
import { mintDomainTxtToken } from './domainDns';
import { computeSessionExpiresAt, sessionTimeoutDefaults } from './sessionPolicy';

export async function listSessions(tenantId: string) {
  return q(
    `SELECT id, user_id, sid, expires_at, revoked_at, created_at, last_activity_at,
            idle_timeout_seconds, absolute_timeout_seconds, reauth_at
       FROM sessions WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 100`,
    [tenantId],
  );
}

export async function createSession(input: {
  tenantId: string;
  userId: string;
  ttlHours?: number;
}) {
  const id = randomUUID();
  const sid = randomBytes(24).toString('hex');
  const now = new Date();
  const nowIso = now.toISOString();
  const { idleSeconds, absoluteSeconds } = sessionTimeoutDefaults();
  const expires = computeSessionExpiresAt(now, input.ttlHours ?? 12);
  await exec(
    `INSERT INTO sessions
       (id, tenant_id, user_id, sid, expires_at, revoked_at, created_at,
        last_activity_at, idle_timeout_seconds, absolute_timeout_seconds)
     VALUES ($1,$2,$3,$4,$5,NULL,$6,$6,$7,$8)`,
    [id, input.tenantId, input.userId, sid, expires, nowIso, idleSeconds, absoluteSeconds],
  );
  return { id, sid, expiresAt: expires };
}

export async function revokeSession(tenantId: string, id: string) {
  const now = new Date().toISOString();
  await exec(
    `UPDATE sessions SET revoked_at = $3 WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL`,
    [tenantId, id, now],
  );
}

export async function listVerifiedDomains(tenantId: string) {
  return q(`SELECT * FROM verified_domains WHERE tenant_id = $1 ORDER BY domain`, [tenantId]);
}

export async function addVerifiedDomain(input: {
  tenantId: string;
  domain: string;
  enforceSso?: boolean;
}) {
  const id = randomUUID();
  const now = new Date().toISOString();
  const domain = input.domain.toLowerCase();
  const txtToken = mintDomainTxtToken();
  await exec(
    `INSERT INTO verified_domains (id, tenant_id, domain, verified_at, enforce_sso, txt_token, created_at)
     VALUES ($1,$2,$3,NULL,$4,$5,$6)
     ON CONFLICT (tenant_id, domain) DO UPDATE
       SET enforce_sso = EXCLUDED.enforce_sso,
           txt_token = CASE
             WHEN verified_domains.verified_at IS NULL THEN EXCLUDED.txt_token
             ELSE verified_domains.txt_token
           END`,
    [id, input.tenantId, domain, input.enforceSso ?? false, txtToken, now],
  );
  const row = await q1<{ txt_token: string; verified_at: string | null }>(
    `SELECT txt_token, verified_at FROM verified_domains WHERE tenant_id = $1 AND domain = $2`,
    [input.tenantId, domain],
  );
  return {
    id,
    domain,
    verifiedAt: row?.verified_at ?? null,
    txtToken: row?.txt_token ?? txtToken,
    pendingVerification: !row?.verified_at,
  };
}

export async function setDomainEnforceSso(input: {
  tenantId: string;
  domain: string;
  enforceSso: boolean;
}) {
  if (input.enforceSso) {
    const verified = await q1<{ verified_at: string | null }>(
      `SELECT verified_at FROM verified_domains WHERE tenant_id = $1 AND lower(domain) = lower($2)`,
      [input.tenantId, input.domain],
    );
    if (!verified?.verified_at) {
      return { ok: false, domain: input.domain.toLowerCase(), enforceSso: input.enforceSso, code: 'domain_unverified' };
    }
  }
  const changed = await exec(
    `UPDATE verified_domains SET enforce_sso = $3
       WHERE tenant_id = $1 AND lower(domain) = lower($2)`,
    [input.tenantId, input.domain, input.enforceSso],
  );
  return { ok: changed > 0, domain: input.domain.toLowerCase(), enforceSso: input.enforceSso };
}

export async function mintScimToken(input: { tenantId: string; label?: string; rawToken: string }) {
  const id = randomUUID();
  const now = new Date().toISOString();
  const tokenHash = createHash('sha256').update(input.rawToken).digest('hex');
  await exec(
    `INSERT INTO scim_tokens (id, tenant_id, token_hash, label, revoked_at, created_at)
     VALUES ($1,$2,$3,$4,NULL,$5)`,
    [id, input.tenantId, tokenHash, input.label ?? '', now],
  );
  return { id, createdAt: now };
}

/** T-P7-SCIM-06 — revoke SCIM bearer so lookup_scim_token returns null. */
export async function revokeScimToken(tenantId: string, tokenId: string): Promise<boolean> {
  const now = new Date().toISOString();
  const changed = await exec(
    `UPDATE scim_tokens SET revoked_at = $3
       WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL`,
    [tenantId, tokenId, now],
  );
  return changed > 0;
}

/** Metadata only — never returns raw token or hash. */
export async function listScimTokens(tenantId: string) {
  return q(
    `SELECT id, label, revoked_at, created_at
       FROM scim_tokens
      WHERE tenant_id = $1
      ORDER BY created_at DESC
      LIMIT 50`,
    [tenantId],
  );
}

export async function listTeams(tenantId: string) {
  return q(`SELECT * FROM teams WHERE tenant_id = $1 ORDER BY name`, [tenantId]);
}

export async function createTeam(input: { tenantId: string; name: string }) {
  const id = randomUUID();
  await exec(`INSERT INTO teams (id, tenant_id, name) VALUES ($1,$2,$3)`, [
    id,
    input.tenantId,
    input.name,
  ]);
  return { id, name: input.name };
}

export async function listCustomRoles(tenantId: string) {
  return q(`SELECT * FROM custom_roles WHERE tenant_id = $1 ORDER BY name`, [tenantId]);
}

export async function createCustomRole(input: {
  tenantId: string;
  name: string;
  capabilities: string[];
}) {
  const id = randomUUID();
  await exec(
    `INSERT INTO custom_roles (id, tenant_id, name, capabilities) VALUES ($1,$2,$3,$4::jsonb)`,
    [id, input.tenantId, input.name, JSON.stringify(input.capabilities)],
  );
  return { id };
}

export async function listRunners(tenantId: string) {
  return q(`SELECT * FROM runners WHERE tenant_id = $1 ORDER BY created_at DESC`, [tenantId]);
}

export async function registerRunner(input: {
  tenantId: string;
  name: string;
  publicKey: string;
}) {
  const id = randomUUID();
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO runners (id, tenant_id, name, public_key, last_seen_at, created_at)
     VALUES ($1,$2,$3,$4,NULL,$5)`,
    [id, input.tenantId, input.name, input.publicKey, now],
  );
  return { id, createdAt: now };
}

export async function getTenantEnterprise(tenantId: string) {
  return q1<{ id: string; name: string; region: string | null; deployment: string | null; retention_policy: unknown }>(
    `SELECT id, name, region, deployment, retention_policy FROM tenants WHERE id = $1`,
    [tenantId],
  );
}

export async function updateTenantEnterprise(input: {
  tenantId: string;
  region?: string | null;
  deployment?: string | null;
  retentionPolicy?: unknown;
}) {
  await exec(
    `UPDATE tenants
        SET region = COALESCE($2, region),
            deployment = COALESCE($3, deployment),
            retention_policy = COALESCE($4::jsonb, retention_policy)
      WHERE id = $1`,
    [
      input.tenantId,
      input.region ?? null,
      input.deployment ?? null,
      input.retentionPolicy == null ? null : JSON.stringify(input.retentionPolicy),
    ],
  );
  return getTenantEnterprise(input.tenantId);
}

export async function recordAuditAnchor(input: {
  tenantId: string;
  tipHash: string;
  tipId: string;
  externalUri?: string | null;
}) {
  const id = randomUUID();
  const now = new Date().toISOString();
  // Schema matches 0036 (+ 0053 rename from day/root_hash/object_uri if needed).
  await exec(
    `INSERT INTO audit_anchors (id, tenant_id, tip_id, tip_hash, external_uri, created_at)
     VALUES ($1,$2,$3,$4,$5,$6)`,
    [id, input.tenantId, input.tipId, input.tipHash, input.externalUri ?? null, now],
  );
  return { id, createdAt: now, tipHash: input.tipHash, tipId: input.tipId };
}

export async function listAuditAnchors(tenantId: string) {
  return q(
    `SELECT * FROM audit_anchors WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 50`,
    [tenantId],
  );
}
