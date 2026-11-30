/**
 * Setting up the GitHub App from the console and connecting repositories through it.
 *
 *   POST /github/app/manifest            the manifest and signed state the console posts to github.com
 *   POST /github/app/manifest/convert    GitHub's one-time code exchanged for the App, stored sealed
 *   POST /github/installations/claim     an installation tied to the tenant, after proving who installed it
 *   GET  /github/installations           this tenant's installations
 *   GET  /github/installations/:id/repositories   what an installation was given, to pick from
 *
 * A GitHub account connected by sign-in, to create a repository on it (services/github/userConnection.ts):
 *   GET  /github/connection                      whether this person has connected, and as which login
 *   POST /github/connection/start                the GitHub sign-in link, with a signed state
 *   GET  /github/oauth/callback                  GitHub sends the browser back here; redirects to the console
 *   POST /github/connection/disconnect           deletes the sealed token
 *   POST /github/user/repos                      a private repository on that account, filled from a project
 */
import fs from 'node:fs';
import path from 'node:path';
import type { FastifyInstance, FastifyReply } from 'fastify';
import { getArtifactsDir, q, q1, withTenant } from '../db/client';
import { writeAudit } from '../services/audit';
import { recordGithubInstallation } from '../services/github';
import { resolveAppCredentials, storeApp } from '../services/github/appConfig';
import { GithubFetchError, NOT_CONFIGURED } from '../services/github/fetch';
import { buildManifest, convertManifestCode, manifestPostUrl, signState, verifyState } from '../services/github/manifest';
import { listInstallationRepos, verifyInstallationOwner } from '../services/github/oauth';
import {
  authorizeUrl,
  connectionLogin,
  connectionToken,
  createRepo,
  exchangeCode,
  oauthConfig,
  oauthRedirect,
  OAUTH_NOT_CONFIGURED,
  pushFiles,
  removeConnection,
  saveConnection,
  signOAuthState,
  verifyOAuthState,
} from '../services/github/userConnection';
import { walkFiles } from '../services/stack';

/** No HTTP status: refused before GitHub was asked. 401 or 403: GitHub said no to this person. Otherwise GitHub failed. */
export function sendGithubError(reply: FastifyReply, error: unknown) {
  const message = error instanceof Error ? error.message : String(error);
  if (error instanceof GithubFetchError) {
    const status =
      error.status === null ? 400 : error.status === 401 || error.status === 403 ? 403 : error.status === 404 ? 404 : error.status === 422 ? 422 : 502;
    return reply.code(status).send({ error: message });
  }
  return reply.code(502).send({ error: message });
}

const str = (v: unknown) => (typeof v === 'string' ? v.trim() : '');

export async function registerGithubRoutes(app: FastifyInstance) {
  const manage = { preHandler: [app.authenticate, app.authorize('tenant.manage')] };
  const auth = { preHandler: [app.authenticate] };

  app.post('/github/app/manifest', manage, async (req, reply) => {
    if (await resolveAppCredentials()) return reply.code(409).send({ error: 'This server already has a GitHub App.' });
    const body = (req.body ?? {}) as { name?: unknown; organization?: unknown };
    try {
      const state = signState(req.user.tenantId, req.user.id);
      return { postUrl: manifestPostUrl(state, str(body.organization) || null), manifest: buildManifest({ name: str(body.name) }), state };
    } catch (error) {
      return sendGithubError(reply, error);
    }
  });

  app.post('/github/app/manifest/convert', manage, async (req, reply) => {
    const body = (req.body ?? {}) as { code?: unknown; state?: unknown };
    try {
      verifyState(str(body.state), req.user.tenantId, req.user.id);
    } catch (error) {
      return sendGithubError(reply, error);
    }
    if (await resolveAppCredentials()) return reply.code(409).send({ error: 'This server already has a GitHub App.' });
    try {
      const created = await convertManifestCode(str(body.code));
      await storeApp(created, req.user.tenantId);
      await writeAudit({
        tenantId: req.user.tenantId,
        actorUserId: req.user.id,
        action: 'github.app_created',
        resourceType: 'github_app',
        resourceId: created.appId,
        metadata: { slug: created.slug, owner: created.owner },
      });
      return { app: { id: created.appId, slug: created.slug, name: created.name, htmlUrl: created.htmlUrl, installUrl: `https://github.com/apps/${created.slug}/installations/new` } };
    } catch (error) {
      return sendGithubError(reply, error);
    }
  });

  app.post('/github/installations/claim', auth, async (req, reply) => {
    const body = (req.body ?? {}) as { code?: unknown; installationId?: unknown };
    const installationId = str(body.installationId) || (typeof body.installationId === 'number' ? String(body.installationId) : '');
    const github = await resolveAppCredentials();
    if (!github) return reply.code(400).send({ error: NOT_CONFIGURED });
    try {
      const verified = await verifyInstallationOwner(github, str(body.code), installationId);
      const owner = await q1<{ tenant_id: string }>('SELECT tenant_id FROM lookup_installation($1)', [installationId]);
      if (owner && owner.tenant_id !== req.user.tenantId) return reply.code(409).send({ error: 'This installation is connected to another workspace.' });
      await recordGithubInstallation({
        tenantId: req.user.tenantId,
        installationId,
        accountLogin: verified.accountLogin ?? undefined,
        actorUserId: req.user.id,
        verified: true,
      });
      return { installation: { installationId, accountLogin: verified.accountLogin, accountType: verified.accountType, verified: true } };
    } catch (error) {
      return sendGithubError(reply, error);
    }
  });

  app.get('/github/installations', auth, async (req) => {
    const rows = await q<{ installation_id: string; account_login: string | null; created_at: string; suspended_at: string | null }>(
      'SELECT installation_id, account_login, created_at, suspended_at FROM github_installations WHERE tenant_id = $1 ORDER BY created_at DESC',
      [req.user.tenantId]
    );
    return { installations: rows.map((r) => ({ installationId: r.installation_id, accountLogin: r.account_login, createdAt: r.created_at, suspended: Boolean(r.suspended_at) })) };
  });

  app.get('/github/installations/:id/repositories', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const mine = await q1('SELECT 1 FROM github_installations WHERE installation_id = $1 AND tenant_id = $2', [id, req.user.tenantId]);
    if (!mine) return reply.code(404).send({ error: 'Not found' });
    const github = await resolveAppCredentials();
    if (!github) return reply.code(400).send({ error: NOT_CONFIGURED });
    try {
      const repos = await listInstallationRepos(github, id);
      const connected = await q<{ id: string; github_repo_full_name: string }>(
        'SELECT id, github_repo_full_name FROM projects WHERE tenant_id = $1 AND github_installation_id = $2 AND github_repo_full_name IS NOT NULL',
        [req.user.tenantId, id]
      );
      const byRepo = new Map(connected.map((p) => [p.github_repo_full_name, p.id]));
      return { repositories: repos.map((r) => ({ ...r, projectId: byRepo.get(r.fullName) ?? null })) };
    } catch (error) {
      return sendGithubError(reply, error);
    }
  });

  // ---- a GitHub account connected by sign-in, for creating a repository from a project ----

  app.get('/github/connection', auth, async (req) => {
    const login = await connectionLogin(req.user.tenantId, req.user.id);
    return { configured: Boolean(oauthConfig()), connected: Boolean(login), login };
  });

  app.post('/github/connection/start', auth, async (req, reply) => {
    const config = oauthConfig();
    if (!config) return reply.code(400).send({ error: OAUTH_NOT_CONFIGURED });
    return { url: authorizeUrl(config, signOAuthState(req.user.tenantId, req.user.id)) };
  });

  // GitHub's browser redirect back to us: no session here, so the signed state says who started it.
  app.get('/github/oauth/callback', async (req, reply) => {
    const query = req.query as { code?: unknown; state?: unknown; error?: unknown };
    if (typeof query.error === 'string') return reply.redirect(oauthRedirect({ ok: false, reason: `GitHub sign-in was not completed (${query.error})` }));
    let who: { tenantId: string; userId: string };
    try {
      who = verifyOAuthState(str(query.state));
    } catch (error) {
      return reply.redirect(oauthRedirect({ ok: false, reason: error instanceof Error ? error.message : String(error) }));
    }
    const config = oauthConfig();
    if (!config) return reply.redirect(oauthRedirect({ ok: false, reason: OAUTH_NOT_CONFIGURED }));
    try {
      const { token, login } = await exchangeCode(config, str(query.code));
      await withTenant(who.tenantId, who.userId, async () => {
        await saveConnection(who.tenantId, who.userId, login, token);
        await writeAudit({ tenantId: who.tenantId, actorUserId: who.userId, action: 'github.user_connected', resourceType: 'github_user', resourceId: login, metadata: { login } });
      });
      return reply.redirect(oauthRedirect({ ok: true }));
    } catch (error) {
      return reply.redirect(oauthRedirect({ ok: false, reason: error instanceof Error ? error.message : String(error) }));
    }
  });

  app.post('/github/connection/disconnect', auth, async (req) => {
    await removeConnection(req.user.tenantId, req.user.id);
    await writeAudit({ tenantId: req.user.tenantId, actorUserId: req.user.id, action: 'github.user_disconnected', resourceType: 'github_user', resourceId: req.user.id, metadata: {} });
    return { connected: false };
  });

  /** A new private repository on the signed-in account, filled with the project's files as its first commit. */
  app.post('/github/user/repos', manage, async (req, reply) => {
    const body = (req.body ?? {}) as { name?: unknown; projectId?: unknown };
    const name = str(body.name);
    const projectId = str(body.projectId);
    const tenantId = req.user.tenantId;
    const conn = await connectionToken(tenantId, req.user.id);
    if (!conn) return reply.code(409).send({ error: 'Connect your GitHub account first (GitHub page, Connect GitHub).' });
    const project = await q1<{ id: string; name: string }>('SELECT id, name FROM projects WHERE id = $1 AND tenant_id = $2', [projectId, tenantId]);
    if (!project) return reply.code(404).send({ error: 'Not found' });
    const dir = path.join(getArtifactsDir(), tenantId, projectId, 'src');
    if (!fs.existsSync(dir)) return reply.code(400).send({ error: 'This project has no files on the server. Upload its ZIP first.' });
    const files = walkFiles(dir);

    let repo;
    try {
      repo = await createRepo(conn.token, name);
    } catch (error) {
      return sendGithubError(reply, error);
    }
    const audit = (action: string, metadata: Record<string, unknown>) =>
      writeAudit({ tenantId, actorUserId: req.user.id, action, resourceType: 'github_repo', resourceId: repo!.fullName, metadata: { projectId, repo: repo!.fullName, ...metadata } });
    let pushed;
    try {
      pushed = await pushFiles(conn.token, repo.fullName, repo.defaultBranch, files, `Initial commit from SPECTRA Remediate (${Object.keys(files).length} files, from ${project.name})`);
    } catch (error) {
      await audit('github.repo_created', { pushed: false });
      const why = error instanceof Error ? error.message : String(error);
      return reply.code(502).send({
        error: `The repository ${repo.fullName} was created, but pushing the files failed: ${why}. Delete it on GitHub, or push the files to it by hand, then try again.`,
        repo: { fullName: repo.fullName, htmlUrl: repo.htmlUrl },
      });
    }
    await audit('github.repo_created', { pushed: true, commitSha: pushed.commitSha, files: pushed.files });
    const github = await resolveAppCredentials();
    return {
      repo: { fullName: repo.fullName, htmlUrl: repo.htmlUrl, defaultBranch: repo.defaultBranch, commitSha: pushed.commitSha, files: pushed.files },
      installUrl: github?.slug ? `https://github.com/apps/${github.slug}/installations/new` : null,
    };
  });
}
