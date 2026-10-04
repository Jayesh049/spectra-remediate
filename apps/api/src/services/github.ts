import { nanoid } from 'nanoid';
import { exec } from '../db/client';
import { writeAudit } from './audit';

/** Least-privilege GitHub App install stub — real App credentials optional via env */
export async function recordGithubInstallation(opts: {
  tenantId: string;
  installationId: string;
  accountLogin?: string;
  actorUserId?: string;
}) {
  const id = nanoid();
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO github_installations (id, tenant_id, installation_id, account_login, created_at)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (installation_id) DO UPDATE SET account_login = excluded.account_login`,
    [id, opts.tenantId, opts.installationId, opts.accountLogin ?? null, now]
  );

  await writeAudit({
    tenantId: opts.tenantId,
    actorUserId: opts.actorUserId,
    action: 'github.app_installed',
    resourceType: 'github_installation',
    resourceId: opts.installationId,
    metadata: {
      scopes: ['contents:read', 'pull_requests:write', 'metadata'],
      note: 'least privilege: no admin, no push to default branch',
      accountLogin: opts.accountLogin,
    },
  });

  return { installationId: opts.installationId, accountLogin: opts.accountLogin };
}

export async function connectGithubRepo(opts: {
  tenantId: string;
  name: string;
  repoFullName: string;
  installationId: string;
  stagingUrl?: string;
  actorUserId?: string;
}) {
  const now = new Date().toISOString();
  const id = nanoid();
  await exec(
    `INSERT INTO projects (
      id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend,
      github_repo_full_name, github_installation_id, staging_url, created_at, updated_at
    ) VALUES ($1, $2, $3, 'github', 'git_pr', 'none', 'none', $4, $5, $6, $7, $8)`,
    [id, opts.tenantId, opts.name, opts.repoFullName, opts.installationId, opts.stagingUrl ?? null, now, now]
  );

  await writeAudit({
    tenantId: opts.tenantId,
    actorUserId: opts.actorUserId,
    action: 'project.github_connected',
    resourceType: 'project',
    resourceId: id,
    metadata: { repo: opts.repoFullName },
  });

  return { id };
}

export function githubAppConfigured(): boolean {
  return Boolean(process.env.GITHUB_APP_ID && process.env.GITHUB_APP_CLIENT_ID);
}

export function getGithubOnboardingInfo() {
  const slug = process.env.GITHUB_APP_SLUG || null;
  return {
    configured: githubAppConfigured(),
    slug,
    requiredPermissions: {
      contents: 'read',
      pull_requests: 'write',
      metadata: 'read',
      checks: 'write (optional)',
    },
    deniedPermissions: ['administration', 'members', 'secrets', 'push to default branch'],
    installUrl: slug ? `https://github.com/apps/${slug}/installations/new` : null,
    note: 'Set GITHUB_APP_* env vars for real App install. You can also record an installation ID manually after installing the App.',
  };
}
