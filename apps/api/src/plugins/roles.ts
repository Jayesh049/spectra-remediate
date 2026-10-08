/**
 * What each role may do (Phase 0, WP-0.6).
 *
 * Roles are checked after the tenant is set, never instead of it: row-level security decides which
 * rows exist, this decides what may be done with them. A role that is not in the table gets nothing.
 */
export const ROLES = ['owner', 'admin', 'security_analyst', 'developer', 'viewer'] as const;
export type Role = (typeof ROLES)[number];

export const CAPABILITIES = [
  'project.read',
  'project.write',
  // Removing an upload, or a whole project with its findings and history, cannot be undone, so it is
  // its own capability rather than part of project.write.
  'project.delete',
  // Running an uploaded Windows application on the computer SPECTRA runs on (IIS Express) is a
  // decision about that computer, so it is its own capability too.
  'project.host_run',
  'finding.read',
  'finding.write',
  'scan.run',
  'remediation.run',
  'audit.read',
  'token.manage',
  'tenant.manage',
  // Authorising a host outside this computer for the API client to send requests to is a statement
  // that the tenant owns it, made for everyone in the tenant, so it is its own capability.
  'target.authorize',
] as const;
export type Capability = (typeof CAPABILITIES)[number];

const READ_ONLY: Capability[] = ['project.read', 'finding.read'];

const MATRIX: Record<Role, Capability[]> = {
  owner: [...CAPABILITIES],
  admin: [
    'project.read',
    'project.write',
    'project.delete',
    'project.host_run',
    'finding.read',
    'finding.write',
    'scan.run',
    'remediation.run',
    'audit.read',
    'token.manage',
    'target.authorize',
  ],
  security_analyst: [
    'project.read',
    'project.write',
    'finding.read',
    'finding.write',
    'scan.run',
    'remediation.run',
    'audit.read',
  ],
  developer: ['project.read', 'project.write', 'finding.read', 'finding.write', 'scan.run', 'remediation.run'],
  viewer: READ_ONLY,
};

export function isRole(value: unknown): value is Role {
  return typeof value === 'string' && (ROLES as readonly string[]).includes(value);
}

export function can(role: string | undefined | null, capability: Capability): boolean {
  if (!isRole(role)) return false;
  return MATRIX[role].includes(capability);
}

export function capabilitiesOf(role: string | undefined | null): Capability[] {
  return isRole(role) ? [...MATRIX[role]] : [];
}
