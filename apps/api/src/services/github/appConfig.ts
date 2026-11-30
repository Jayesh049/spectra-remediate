/**
 * Which GitHub App this deployment is. Environment variables win, so an operator can always pin the App;
 * otherwise it is the App created from the console for this API's public address (github_app_config),
 * whose secrets are stored sealed and opened only here, in memory.
 */
import { currentScope, exec, q1, withoutTenant } from '../../db/client';
import { open, seal } from '../secrets/box';
import type { AppCredentials } from './app';

export interface ResolvedApp extends AppCredentials {
  clientSecret: string | null;
  webhookSecret: string | null;
  slug: string | null;
  htmlUrl: string | null;
  source: 'env' | 'database';
}

export interface StoredApp {
  appId: string;
  slug: string;
  clientId: string;
  clientSecret: string;
  privateKey: string;
  webhookSecret: string;
  htmlUrl: string;
}

function trimSlash(url: string): string {
  return url.replace(/\/+$/, '');
}

/**
 * The address GitHub reaches this API at: webhooks and the key the App is stored under. PUBLIC_API_URL wins;
 * on Render, which tells every web service its own public address, that is used when it is not set.
 */
export function publicApiUrl(env: NodeJS.ProcessEnv = process.env): string {
  return trimSlash(env.PUBLIC_API_URL || env.RENDER_EXTERNAL_URL || `http://localhost:${env.PORT || 4000}`);
}

/** The console's address: where GitHub sends the browser back to. */
export function publicWebUrl(env: NodeJS.ProcessEnv = process.env): string {
  const fromCors = (env.CORS_ORIGIN || '').split(',').map((s) => s.trim()).find((s) => /^https?:\/\//.test(s));
  return trimSlash(env.PUBLIC_WEB_URL || fromCors || 'http://localhost:3000');
}

export function isLocalUrl(url: string): boolean {
  try {
    const host = new URL(url).hostname;
    return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.endsWith('.localhost');
  } catch {
    return true;
  }
}

function fromEnv(env: NodeJS.ProcessEnv): ResolvedApp | null {
  const appId = env.GITHUB_APP_ID;
  const privateKey = env.GITHUB_APP_PRIVATE_KEY?.replace(/\\n/g, '\n');
  if (!appId || !privateKey) return null;
  return {
    appId,
    privateKey,
    clientId: env.GITHUB_APP_CLIENT_ID,
    clientSecret: env.GITHUB_APP_CLIENT_SECRET || null,
    webhookSecret: env.GITHUB_WEBHOOK_SECRET || null,
    slug: env.GITHUB_APP_SLUG || null,
    htmlUrl: env.GITHUB_APP_SLUG ? `https://github.com/apps/${env.GITHUB_APP_SLUG}` : null,
    source: 'env',
  };
}

const CACHE_MS = 60_000;
let cache: { key: string; at: number; value: ResolvedApp | null } | null = null;

export function clearAppCache(): void {
  cache = null;
}

interface ConfigRow {
  app_id: string;
  slug: string;
  client_id: string;
  html_url: string;
  client_secret_enc: string;
  private_key_enc: string;
  webhook_secret_enc: string;
}

function inScope<T>(fn: () => Promise<T>): Promise<T> {
  return currentScope() ? fn() : withoutTenant(null, fn);
}

async function fromDatabase(apiBaseUrl: string): Promise<ResolvedApp | null> {
  const row = await inScope(() =>
    q1<ConfigRow>(
      `SELECT app_id, slug, client_id, html_url, client_secret_enc, private_key_enc, webhook_secret_enc
         FROM github_app_config WHERE api_base_url = $1`,
      [apiBaseUrl]
    )
  );
  if (!row) return null;
  return {
    appId: row.app_id,
    privateKey: open(row.private_key_enc),
    clientId: row.client_id,
    clientSecret: open(row.client_secret_enc),
    webhookSecret: open(row.webhook_secret_enc),
    slug: row.slug,
    htmlUrl: row.html_url,
    source: 'database',
  };
}

/** The App's credentials, or null when this deployment has no App yet. */
export async function resolveAppCredentials(env: NodeJS.ProcessEnv = process.env): Promise<ResolvedApp | null> {
  const pinned = fromEnv(env);
  if (pinned) return pinned;
  const key = publicApiUrl(env);
  if (cache && cache.key === key && Date.now() - cache.at < CACHE_MS) return cache.value;
  const value = await fromDatabase(key);
  cache = { key, at: Date.now(), value };
  return value;
}

/** Store the App GitHub just created. One per API address; a second one is refused by the primary key. */
export async function storeApp(app: StoredApp, tenantId: string | null, env: NodeJS.ProcessEnv = process.env): Promise<void> {
  await inScope(() =>
    exec(
      `INSERT INTO github_app_config (api_base_url, app_id, slug, client_id, html_url, client_secret_enc, private_key_enc, webhook_secret_enc, created_by_tenant, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [publicApiUrl(env), app.appId, app.slug, app.clientId, app.htmlUrl, seal(app.clientSecret), seal(app.privateKey), seal(app.webhookSecret), tenantId, new Date().toISOString()]
    )
  );
  clearAppCache();
}
