/**
 * Scoped RBAC bridge (Phase 7): colon permissions + role_bindings, ported from enterprise.py.
 */
import { q, q1 } from '../../db/client';
import { isRole, type Role } from '../../plugins/roles';

export const PERMISSIONS: Record<string, ReadonlySet<string>> = {
  viewer: new Set(['findings:read', 'incidents:read']),
  developer: new Set(['findings:read', 'incidents:read', 'fixes:request']),
  security_analyst: new Set([
    'findings:read',
    'findings:update',
    'incidents:read',
    'incidents:update',
    'actions:approve:contain',
  ]),
  admin: new Set([
    'findings:read',
    'findings:update',
    'incidents:read',
    'incidents:update',
    'actions:approve:contain',
    'actions:approve:block',
    'members:manage',
    'integrations:manage',
  ]),
  owner: new Set([
    'findings:read',
    'findings:update',
    'incidents:read',
    'incidents:update',
    'actions:approve:contain',
    'actions:approve:block',
    'members:manage',
    'integrations:manage',
  ]),
};

export type ScopedBinding = { role: string; scope: string };

function builtinGrants(role: Role): ReadonlySet<string> {
  return PERMISSIONS[role] ?? new Set();
}

function grantsFromCapabilities(capabilities: unknown): Set<string> {
  if (!Array.isArray(capabilities)) return new Set();
  return new Set(capabilities.filter((c): c is string => typeof c === 'string'));
}

export function allowed(
  bindings: ScopedBinding[],
  permission: string,
  resourceScopes: Set<string>,
): boolean {
  return bindings.some((b) => {
    const grants = PERMISSIONS[b.role] ?? new Set<string>();
    if (!grants.has(permission)) return false;
    return b.scope === 'tenant' || resourceScopes.has(b.scope);
  });
}

export async function loadBindings(tenantId: string, userId: string): Promise<ScopedBinding[]> {
  const rows = await q<{ role_id: string; scope: string }>(
    `SELECT role_id, scope FROM role_bindings WHERE tenant_id = $1 AND principal = $2`,
    [tenantId, userId],
  );
  return rows.map((r) => ({ role: r.role_id, scope: r.scope }));
}

async function bindingGrantsPermission(
  tenantId: string,
  binding: ScopedBinding,
  permission: string,
  resourceScopes: Set<string>,
): Promise<boolean> {
  if (binding.scope !== 'tenant' && !resourceScopes.has(binding.scope)) return false;
  try {
    const custom = await q1<{ capabilities: unknown }>(
      `SELECT capabilities FROM custom_roles WHERE tenant_id = $1 AND id = $2`,
      [tenantId, binding.role],
    );
    if (custom) {
      return grantsFromCapabilities(custom.capabilities).has(permission);
    }
  } catch {
    // custom_roles.capabilities may be absent on older DBs — fall through to builtins.
  }
  return (PERMISSIONS[binding.role] ?? new Set()).has(permission);
}

export function builtinAllows(role: string | undefined | null, permission: string): boolean {
  if (!isRole(role)) return false;
  return builtinGrants(role).has(permission);
}

export async function canApproveSealTier(input: {
  tenantId: string;
  userId: string;
  flatRole: string;
  actionTier: 'contain' | 'block';
  resourceScopes?: Set<string>;
}): Promise<boolean> {
  const permission = input.actionTier === 'block' ? 'actions:approve:block' : 'actions:approve:contain';
  if (builtinAllows(input.flatRole, permission)) return true;
  const bindings = await loadBindings(input.tenantId, input.userId);
  if (!bindings.length) return false;
  const scopes = input.resourceScopes ?? new Set(['tenant']);
  for (const binding of bindings) {
    if (await bindingGrantsPermission(input.tenantId, binding, permission, scopes)) return true;
  }
  return false;
}

export type RoleBindingRow = {
  id: string;
  principal: string;
  roleId: string;
  scope: string;
  createdAt: string;
};

/** Tenant-wide role binding list for Choice 1.A console (POST alone is incomplete). */
export async function listRoleBindings(tenantId: string): Promise<RoleBindingRow[]> {
  const rows = await q<{
    id: string;
    principal: string;
    role_id: string;
    scope: string;
    created_at: string | Date;
  }>(
    `SELECT id, principal, role_id, scope, created_at
       FROM role_bindings
      WHERE tenant_id = $1
      ORDER BY created_at DESC
      LIMIT 200`,
    [tenantId],
  );
  return rows.map((r) => ({
    id: r.id,
    principal: r.principal,
    roleId: r.role_id,
    scope: r.scope,
    createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
  }));
}

export async function bindRole(input: {
  tenantId: string;
  principal: string;
  roleId: string;
  scope?: string;
}): Promise<{ id: string }> {
  const { randomUUID } = await import('node:crypto');
  const { exec } = await import('../../db/client');
  const id = randomUUID();
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO role_bindings (id, tenant_id, principal, role_id, scope, created_at)
     VALUES ($1,$2,$3,$4,$5,$6)`,
    [id, input.tenantId, input.principal, input.roleId, input.scope ?? 'tenant', now],
  );
  return { id };
}