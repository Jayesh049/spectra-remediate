/**
 * SCIM 2.0 patch apply (Phase 7): RFC 7644 PatchOp + Okta/Entra shapes; kill path revokes sessions + API tokens.
 */
import { exec } from '../../db/client';

const FILTERED = /^(\w+)\[(\w+) eq "([^"]+)"\]\.(\w+)$/;

function coerceValue(value: unknown): unknown {
  if (typeof value === 'string' && /^(true|false)$/i.test(value)) {
    return value.toLowerCase() === 'true';
  }
  return value;
}

function setPath(user: Record<string, unknown>, path: string, value: unknown): void {
  const m = FILTERED.exec(path);
  if (m) {
    const [, attr, key, want, sub] = m;
    const items = (user[attr] as Array<Record<string, unknown>> | undefined) ?? [];
    user[attr] = items;
    let item = items.find((i) => i[key] === want);
    if (!item) {
      item = { [key]: want };
      items.push(item);
    }
    item[sub] = value;
    return;
  }
  const parts = path.split('.');
  let target: Record<string, unknown> = user;
  for (let i = 0; i < parts.length - 1; i++) {
    const p = parts[i]!;
    const next = target[p];
    if (!next || typeof next !== 'object' || Array.isArray(next)) {
      target[p] = {};
    }
    target = target[p] as Record<string, unknown>;
  }
  target[parts[parts.length - 1]!] = value;
}

function removePath(user: Record<string, unknown>, path: string): void {
  const m = FILTERED.exec(path);
  if (m) {
    const [, attr, key, want] = m;
    const items = user[attr];
    if (Array.isArray(items)) {
      user[attr] = items.filter((i) => (i as Record<string, unknown>)[key] !== want);
    }
    return;
  }
  const parts = path.split('.');
  let target: Record<string, unknown> = user;
  for (let i = 0; i < parts.length - 1; i++) {
    const child = target[parts[i]!];
    if (!child || typeof child !== 'object' || Array.isArray(child)) return;
    target = child as Record<string, unknown>;
  }
  delete target[parts[parts.length - 1]!];
}

export type ScimPatchOp = { op?: string; path?: string; value?: unknown };

export function applyScimPatch(user: Record<string, unknown>, operations: ScimPatchOp[]): Record<string, unknown> {
  const out = structuredClone(user);
  for (const op of operations) {
    const kind = (op.op ?? '').toLowerCase();
    const path = op.path;
    if (kind === 'add' || kind === 'replace') {
      if (path) {
        setPath(out, path, coerceValue(op.value));
      } else if (op.value && typeof op.value === 'object' && !Array.isArray(op.value)) {
        for (const [k, v] of Object.entries(op.value as Record<string, unknown>)) {
          setPath(out, k, coerceValue(v));
        }
      }
    } else if (kind === 'remove') {
      if (!path) throw new Error('remove requires a path');
      removePath(out, path);
    } else if (kind) {
      throw new Error(`unsupported op ${op.op}`);
    }
  }
  return out;
}

export function patchDeactivatesUser(patched: Record<string, unknown>): boolean {
  return patched.active === false;
}

export async function applyScimActiveFalse(tenantId: string, userId: string): Promise<void> {
  const now = new Date().toISOString();
  await exec(
    `UPDATE sessions SET revoked_at = $3 WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL`,
    [tenantId, userId, now],
  );
  await exec(
    `UPDATE api_tokens SET revoked_at = $3
       WHERE tenant_id = $1 AND created_by = $2 AND revoked_at IS NULL`,
    [tenantId, userId, now],
  );
}

export type ScimUserDbPatch = {
  name?: string;
  email?: string;
  deactivated: boolean;
};

/** Map a patched SCIM user dict onto columns we persist. */
export function scimDictToDbPatch(patched: Record<string, unknown>): ScimUserDbPatch {
  let name: string | undefined;
  if (typeof patched.displayName === 'string' && patched.displayName.trim()) {
    name = patched.displayName.trim();
  } else if (patched.name && typeof patched.name === 'object') {
    const n = patched.name as Record<string, unknown>;
    if (typeof n.formatted === 'string' && n.formatted.trim()) name = n.formatted.trim();
  }
  let email: string | undefined;
  if (typeof patched.userName === 'string' && patched.userName.includes('@')) {
    email = patched.userName.trim().toLowerCase();
  }
  const emails = patched.emails;
  if (Array.isArray(emails)) {
    const work = emails.find(
      (e) => e && typeof e === 'object' && (e as { type?: string }).type === 'work',
    ) as { value?: string } | undefined;
    const primary = emails.find(
      (e) => e && typeof e === 'object' && (e as { primary?: boolean }).primary,
    ) as { value?: string } | undefined;
    const pick = work?.value ?? primary?.value ?? (emails[0] as { value?: string } | undefined)?.value;
    if (typeof pick === 'string' && pick.includes('@')) email = pick.trim().toLowerCase();
  }
  return {
    name,
    email,
    deactivated: patchDeactivatesUser(patched),
  };
}

export async function persistScimUserPatch(tenantId: string, userId: string, patch: ScimUserDbPatch): Promise<void> {
  if (patch.name) {
    await exec(`UPDATE users SET name = $3 WHERE tenant_id = $1 AND id = $2`, [tenantId, userId, patch.name]);
  }
  if (patch.email) {
    await exec(`UPDATE users SET email = $3 WHERE tenant_id = $1 AND id = $2`, [tenantId, userId, patch.email]);
  }
  if (patch.deactivated) {
    await applyScimActiveFalse(tenantId, userId);
  }
}