/**
 * Phase 7 session policy: idle + absolute bounds, activity touch, SEAL reauth window.
 */
import { exec, q1 } from '../../db/client';

export const DEFAULT_IDLE_TIMEOUT_SECONDS = 43_200;
export const DEFAULT_ABSOLUTE_TIMEOUT_SECONDS = 86_400;
/** Step-up MFA / password reauth validity for block-tier SEAL consume. */
export const DEFAULT_REAUTH_WINDOW_SECONDS = 300;

export function reauthWindowSeconds(): number {
  const raw = process.env.SEAL_REAUTH_WINDOW_SECONDS;
  if (raw && /^\d+$/.test(raw)) return Number(raw);
  return DEFAULT_REAUTH_WINDOW_SECONDS;
}

export function sessionTimeoutDefaults(): { idleSeconds: number; absoluteSeconds: number } {
  const idle = Number(process.env.SPECTRA_SESSION_IDLE_SECONDS ?? DEFAULT_IDLE_TIMEOUT_SECONDS);
  const absolute = Number(process.env.SPECTRA_SESSION_ABSOLUTE_SECONDS ?? DEFAULT_ABSOLUTE_TIMEOUT_SECONDS);
  return {
    idleSeconds: Number.isFinite(idle) && idle > 0 ? idle : DEFAULT_IDLE_TIMEOUT_SECONDS,
    absoluteSeconds: Number.isFinite(absolute) && absolute > 0 ? absolute : DEFAULT_ABSOLUTE_TIMEOUT_SECONDS,
  };
}

export function computeSessionExpiresAt(createdAt: Date, ttlHours: number): string {
  const { absoluteSeconds } = sessionTimeoutDefaults();
  const byTtl = createdAt.getTime() + ttlHours * 3_600_000;
  const byAbsolute = createdAt.getTime() + absoluteSeconds * 1000;
  return new Date(Math.min(byTtl, byAbsolute)).toISOString();
}

export async function touchSessionActivity(sid: string): Promise<void> {
  await exec(`SELECT touch_active_session($1)`, [sid]);
}

function parseIso(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  return Number.isFinite(t) ? t : null;
}

/** App-layer idle + absolute enforcement (mirrors lookup_active_session). */
export async function isSessionPolicyValid(tenantId: string, sid: string): Promise<boolean> {
  const row = await q1<{
    revoked_at: string | null;
    expires_at: string;
    created_at: string;
    last_activity_at: string | null;
    idle_timeout_seconds: number | null;
    absolute_timeout_seconds: number | null;
  }>(
    `SELECT revoked_at, expires_at, created_at, last_activity_at, idle_timeout_seconds, absolute_timeout_seconds
       FROM sessions WHERE tenant_id = $1 AND sid = $2`,
    [tenantId, sid],
  );
  if (!row || row.revoked_at) return false;
  const now = Date.now();
  const expires = parseIso(row.expires_at);
  if (expires != null && expires <= now) return false;
  const { idleSeconds, absoluteSeconds } = sessionTimeoutDefaults();
  const idleLimit = (row.idle_timeout_seconds ?? idleSeconds) * 1000;
  const absoluteLimit = (row.absolute_timeout_seconds ?? absoluteSeconds) * 1000;
  const created = parseIso(row.created_at);
  if (created != null && created + absoluteLimit <= now) return false;
  const last = parseIso(row.last_activity_at) ?? created;
  if (last != null && last + idleLimit <= now) return false;
  return true;
}

export async function recordSessionReauth(tenantId: string, sid: string): Promise<string> {
  const now = new Date().toISOString();
  await exec(
    `UPDATE sessions SET reauth_at = $3 WHERE tenant_id = $1 AND sid = $2 AND revoked_at IS NULL`,
    [tenantId, sid, now],
  );
  return now;
}

export async function sessionReauthIsFresh(tenantId: string, sid: string): Promise<boolean> {
  const row = await q1<{ reauth_at: string | null }>(
    `SELECT reauth_at FROM sessions WHERE tenant_id = $1 AND sid = $2 AND revoked_at IS NULL`,
    [tenantId, sid],
  );
  if (!row?.reauth_at) return false;
  const at = Date.parse(row.reauth_at);
  if (!Number.isFinite(at)) return false;
  return Date.now() - at <= reauthWindowSeconds() * 1000;
}