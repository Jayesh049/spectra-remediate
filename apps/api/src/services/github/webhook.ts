/**
 * Receiving events from GitHub (Phase 1, WP-1.7).
 *
 * A webhook is untrusted until its signature checks out, and the tenant is unknown until the
 * installation it names is looked up. So the order is fixed: verify the signature, remember the
 * delivery id so a redelivery does not scan twice, find the installation, and only then open a
 * transaction for that tenant.
 */
import crypto from 'node:crypto';
import { exec, q1, withoutTenant } from '../../db/client';

export type WebhookEvent = 'push' | 'pull_request' | 'installation' | 'installation_repositories' | 'ping' | string;

export interface VerificationResult {
  ok: boolean;
  reason?: string;
}

/**
 * Check `X-Hub-Signature-256` against the raw body. The comparison is timing safe, and a SHA-1
 * signature is refused outright: it is the old scheme and accepting it would let an attacker choose
 * the weaker one.
 */
export function verifySignature(rawBody: Buffer | string, signatureHeader: string | undefined, secret: string): VerificationResult {
  if (!secret) return { ok: false, reason: 'no webhook secret is configured' };
  if (!signatureHeader) return { ok: false, reason: 'no signature' };
  if (signatureHeader.startsWith('sha1=')) return { ok: false, reason: 'sha1 signatures are not accepted' };
  if (!signatureHeader.startsWith('sha256=')) return { ok: false, reason: 'unknown signature scheme' };

  const expected = `sha256=${crypto.createHmac('sha256', secret).update(rawBody).digest('hex')}`;
  const a = Buffer.from(signatureHeader);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return { ok: false, reason: 'signature does not match' };
  if (!crypto.timingSafeEqual(a, b)) return { ok: false, reason: 'signature does not match' };
  return { ok: true };
}

export function signPayload(rawBody: Buffer | string, secret: string): string {
  return `sha256=${crypto.createHmac('sha256', secret).update(rawBody).digest('hex')}`;
}

/**
 * Record that a delivery was handled. Returns false when it has been seen before, which is how a
 * redelivery is turned into a no-op rather than a second scan.
 */
export async function claimDelivery(deliveryId: string, event: string): Promise<boolean> {
  if (!deliveryId) return true; // nothing to dedupe on; better to handle it than to drop it
  const inserted = await withoutTenant(null, async () =>
    exec(
      `INSERT INTO webhook_deliveries (delivery_id, event, received_at)
       VALUES ($1, $2, $3) ON CONFLICT (delivery_id) DO NOTHING`,
      [deliveryId, event, new Date().toISOString()]
    )
  );
  return inserted === 1;
}

export interface InstallationRecord {
  id: string;
  tenantId: string;
  installationId: string;
  accountLogin: string | null;
  suspendedAt: string | null;
}

/** Find which tenant an installation belongs to, before any tenant is known. */
export async function lookupInstallation(installationId: string): Promise<InstallationRecord | null> {
  const row = await withoutTenant(null, async () =>
    q1<{ id: string; tenant_id: string; installation_id: string; account_login: string | null; suspended_at: string | null }>(
      'SELECT id, tenant_id, installation_id, account_login, suspended_at FROM lookup_installation($1)',
      [installationId]
    )
  );
  if (!row) return null;
  return {
    id: row.id,
    tenantId: row.tenant_id,
    installationId: row.installation_id,
    accountLogin: row.account_login,
    suspendedAt: row.suspended_at,
  };
}

export interface ScanIntent {
  kind: 'scan';
  installationId: string;
  repoFullName: string;
  commitSha: string;
  ref: string | null;
  trigger: 'push' | 'pull_request';
  prNumber: number | null;
  isDefaultBranch: boolean;
}

export interface InstallationIntent {
  kind: 'installation';
  installationId: string;
  action: string;
  accountLogin: string | null;
  accountType: string | null;
  repositories: string[];
}

export interface IgnoredIntent {
  kind: 'ignore';
  reason: string;
}

/** A pull request was closed: merged or not. Fix pull requests are counted from this. */
export interface PullRequestClosedIntent {
  kind: 'pr_closed';
  installationId: string;
  repoFullName: string;
  number: number;
  merged: boolean;
  headSha: string | null;
  mergedAt: string | null;
  closedAt: string | null;
}

export type WebhookIntent = ScanIntent | InstallationIntent | PullRequestClosedIntent | IgnoredIntent;

interface PushPayload {
  after?: string;
  ref?: string;
  deleted?: boolean;
  repository?: { full_name?: string; default_branch?: string };
  installation?: { id?: number | string };
}

interface PullRequestPayload {
  action?: string;
  number?: number;
  pull_request?: { head?: { sha?: string; ref?: string }; base?: { ref?: string }; draft?: boolean; merged?: boolean; merged_at?: string | null; closed_at?: string | null };
  repository?: { full_name?: string; default_branch?: string };
  installation?: { id?: number | string };
}

interface InstallationPayload {
  action?: string;
  installation?: { id?: number | string; account?: { login?: string; type?: string }; suspended_at?: string | null };
  repositories?: Array<{ full_name?: string }>;
  repositories_added?: Array<{ full_name?: string }>;
}

/**
 * What an event means for us. Nothing here touches the database: it turns a payload into an
 * intention, which the route then carries out inside the right tenant.
 */
export function interpret(event: WebhookEvent, payload: unknown): WebhookIntent {
  const body = (payload ?? {}) as PushPayload & PullRequestPayload & InstallationPayload;
  const installationId = body.installation?.id !== undefined ? String(body.installation.id) : '';

  if (event === 'ping') return { kind: 'ignore', reason: 'ping' };

  if (event === 'installation' || event === 'installation_repositories') {
    return {
      kind: 'installation',
      installationId,
      action: body.action ?? 'unknown',
      accountLogin: body.installation?.account?.login ?? null,
      accountType: body.installation?.account?.type ?? null,
      repositories: [...(body.repositories ?? []), ...(body.repositories_added ?? [])]
        .map((r) => r.full_name)
        .filter((name): name is string => Boolean(name)),
    };
  }

  if (event === 'push') {
    const commit = body.after ?? '';
    if (!installationId || !body.repository?.full_name) return { kind: 'ignore', reason: 'no installation or repository' };
    if (body.deleted) return { kind: 'ignore', reason: 'a deleted branch has nothing to scan' };
    if (!/^[0-9a-f]{40}$/.test(commit) || /^0+$/.test(commit)) return { kind: 'ignore', reason: 'no commit to scan' };
    const ref = body.ref ?? null;
    const defaultBranch = body.repository.default_branch ?? 'main';
    return {
      kind: 'scan',
      installationId,
      repoFullName: body.repository.full_name,
      commitSha: commit,
      ref,
      trigger: 'push',
      prNumber: null,
      isDefaultBranch: ref === `refs/heads/${defaultBranch}`,
    };
  }

  if (event === 'pull_request') {
    const action = body.action ?? '';
    if (action === 'closed') {
      if (!installationId || !body.repository?.full_name || typeof body.number !== 'number') return { kind: 'ignore', reason: 'no installation, repository or number' };
      const merged = Boolean(body.pull_request?.merged);
      return {
        kind: 'pr_closed',
        installationId,
        repoFullName: body.repository.full_name,
        number: body.number,
        merged,
        headSha: body.pull_request?.head?.sha ?? null,
        mergedAt: merged ? body.pull_request?.merged_at ?? new Date().toISOString() : null,
        closedAt: body.pull_request?.closed_at ?? new Date().toISOString(),
      };
    }
    if (!['opened', 'synchronize', 'reopened', 'ready_for_review'].includes(action)) {
      return { kind: 'ignore', reason: `pull request ${action || 'event'} needs no scan` };
    }
    const commit = body.pull_request?.head?.sha ?? '';
    if (!installationId || !body.repository?.full_name) return { kind: 'ignore', reason: 'no installation or repository' };
    if (!/^[0-9a-f]{40}$/.test(commit)) return { kind: 'ignore', reason: 'no commit to scan' };
    return {
      kind: 'scan',
      installationId,
      repoFullName: body.repository.full_name,
      commitSha: commit,
      ref: body.pull_request?.head?.ref ? `refs/heads/${body.pull_request.head.ref}` : null,
      trigger: 'pull_request',
      prNumber: body.number ?? null,
      isDefaultBranch: false,
    };
  }

  return { kind: 'ignore', reason: `nothing to do for ${event}` };
}
