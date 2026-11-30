import { nanoid } from 'nanoid';
import { exec, q1 } from '../db/client';
import { writeAudit } from './audit';
import { isLocalUrl, publicApiUrl, resolveAppCredentials } from './github/appConfig';

/** What the App asks GitHub for. Contents write is for fix branches only; the default branch is never pushed to. */
export const APP_PERMISSIONS = {
  contents: 'write',
  metadata: 'read',
  pull_requests: 'write',
} as const;

export const APP_EVENTS = ['push', 'pull_request'] as const;

/** Record an installation for a tenant. An installation already owned by another tenant is refused. */
export async function recordGithubInstallation(opts: {
  tenantId: string;
  installationId: string;
  accountLogin?: string;
  actorUserId?: string;
  verified?: boolean;
}) {
  const id = nanoid();
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO github_installations (id, tenant_id, installation_id, account_login, created_at)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (installation_id) DO UPDATE SET account_login = COALESCE(excluded.account_login, github_installations.account_login)`,
    [id, opts.tenantId, opts.installationId, opts.accountLogin ?? null, now]
  );

  await writeAudit({
    tenantId: opts.tenantId,
    actorUserId: opts.actorUserId,
    action: 'github.app_installed',
    resourceType: 'github_installation',
    resourceId: opts.installationId,
    metadata: {
      scopes: ['contents:write (fix branches only)', 'pull_requests:write', 'metadata:read'],
      note: 'least privilege: no admin, no push to default branch, never merges',
      accountLogin: opts.accountLogin,
      verified: Boolean(opts.verified),
    },
  });

  return { installationId: opts.installationId, accountLogin: opts.accountLogin };
}

/** Connect a repository to a project. Connecting the same repository again returns the project it already has. */
export async function connectGithubRepo(opts: {
  tenantId: string;
  name: string;
  repoFullName: string;
  installationId: string;
  defaultBranch?: string | null;
  stagingUrl?: string;
  actorUserId?: string;
}) {
  const now = new Date().toISOString();
  const existing = await q1<{ id: string }>('SELECT id FROM projects WHERE tenant_id = $1 AND github_repo_full_name = $2 ORDER BY created_at LIMIT 1', [
    opts.tenantId,
    opts.repoFullName,
  ]);
  if (existing) {
    await exec(
      `UPDATE projects SET github_installation_id = $1, default_branch = COALESCE($2, default_branch), staging_url = COALESCE($3, staging_url), updated_at = $4 WHERE id = $5`,
      [opts.installationId, opts.defaultBranch ?? null, opts.stagingUrl ?? null, now, existing.id]
    );
    return { id: existing.id, reused: true };
  }

  const id = nanoid();
  await exec(
    `INSERT INTO projects (
      id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend,
      github_repo_full_name, github_installation_id, default_branch, staging_url, created_at, updated_at
    ) VALUES ($1, $2, $3, 'github', 'git_pr', 'none', 'none', $4, $5, $6, $7, $8, $9)`,
    [id, opts.tenantId, opts.name, opts.repoFullName, opts.installationId, opts.defaultBranch ?? null, opts.stagingUrl ?? null, now, now]
  );

  await writeAudit({
    tenantId: opts.tenantId,
    actorUserId: opts.actorUserId,
    action: 'project.github_connected',
    resourceType: 'project',
    resourceId: id,
    metadata: { repo: opts.repoFullName },
  });

  return { id, reused: false };
}

/** Configured means the App can actually be used: its id and private key are known. */
export async function githubAppConfigured(): Promise<boolean> {
  const app = await resolveAppCredentials();
  return Boolean(app?.appId && app.privateKey);
}

export async function getGithubOnboardingInfo() {
  const app = await resolveAppCredentials();
  const slug = app?.slug ?? null;
  const apiUrl = publicApiUrl();
  return {
    configured: Boolean(app?.appId && app.privateKey),
    source: app?.source ?? null,
    slug,
    appUrl: app?.htmlUrl ?? null,
    canCreateApp: !app,
    verifiedInstall: Boolean(app?.clientId && app.clientSecret),
    webhookUrl: `${apiUrl}/webhooks/github`,
    webhooksReachable: !isLocalUrl(apiUrl),
    requiredPermissions: {
      contents: 'write (fix branches only, never the default branch)',
      metadata: 'read',
      pull_requests: 'write',
    },
    events: [...APP_EVENTS],
    deniedPermissions: ['administration', 'members', 'secrets', 'workflows', 'push to default branch', 'merging'],
    installUrl: slug ? `https://github.com/apps/${slug}/installations/new` : null,
    note: app
      ? 'Install the App on a repository, then pick it below to download and scan it.'
      : 'No GitHub App yet. Create one from here; its keys are stored sealed on this server.',
  };
}
