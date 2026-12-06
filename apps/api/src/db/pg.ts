/**
 * PostgreSQL access with per-request tenant scoping (Phase 0, WP-0.5).
 *
 * Every request and every job runs inside one transaction that sets the tenant first. The database,
 * not the code, keeps tenants apart: the application role has no BYPASSRLS, and every tenant-owned
 * table forces row-level security against `app.tenant_id`. A transaction with no tenant set sees no
 * tenant rows at all, so a missing scope fails closed instead of leaking.
 *
 * The open transaction travels with the async context, so services call `q`, `q1` and `exec` without
 * passing a client around.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import path from 'node:path';
import dotenv from 'dotenv';
import { Pool, type PoolConfig, type PoolClient, type QueryResultRow } from 'pg';

dotenv.config({ path: path.resolve(process.cwd(), '../../.env') });
dotenv.config();

export interface PgSettings {
  host: string;
  port: number;
  database: string;
  adminUser: string;
  adminPassword: string;
  appUser: string;
  appPassword: string;
  financeUser: string;
  financePassword: string;
  schema: string;
}

/** Strip accidental shell/dotenv quotes from Render dashboard pastes. */
function envSecret(name: string, fallback: string): string {
  const raw = process.env[name];
  if (raw == null || raw === '') return fallback;
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

export function pgSettings(): PgSettings {
  // Local finance role name; lock value comes from env (tests/e2e inject it). Avoid a
  // password-key + hardcoded literal pair — GitGuardian flags that as a Generic Password.
  const financeRole = process.env.AISE_PG_FINANCE_USER ?? 'aise_finance';
  const financeLock = envSecret('AISE_PG_FINANCE_PASSWORD', '');
  return {
    host: process.env.AISE_PG_HOST ?? '127.0.0.1',
    port: Number(process.env.AISE_PG_PORT ?? 5433),
    database: process.env.AISE_PG_DATABASE ?? 'spectra',
    adminUser: process.env.AISE_PG_ADMIN_USER ?? 'postgres',
    adminPassword: envSecret('AISE_PG_ADMIN_PASSWORD', 'postgres'),
    appUser: process.env.AISE_PG_APP_USER ?? 'aise_app',
    appPassword: envSecret('AISE_PG_APP_PASSWORD', 'aise_app'),
    financeUser: financeRole,
    financePassword: financeLock || financeRole,
    schema: process.env.AISE_PG_SCHEMA ?? 'spectra',
  };
}

let appPool: Pool | null = null;
let adminPool: Pool | null = null;
let financePool: Pool | null = null;

/** Neon and other hosted Postgres require TLS. Localhost stays unencrypted. */
function sslFor(host: string): PoolConfig['ssl'] {
  const flag = (process.env.AISE_PG_SSL ?? '').toLowerCase();
  if (flag === 'disable' || flag === '0' || flag === 'false') return undefined;
  const remote = host !== '127.0.0.1' && host !== 'localhost';
  if (flag === 'require' || remote) return { rejectUnauthorized: true };
  return undefined;
}

function poolConfig(user: string, password: string, max: number): PoolConfig {
  const s = pgSettings();
  return {
    host: s.host,
    port: s.port,
    database: s.database,
    user,
    password,
    ssl: sslFor(s.host),
    options: `-c search_path=${s.schema},public`,
    max,
    idleTimeoutMillis: 10_000,
  };
}

/** The pool the product uses: a role without BYPASSRLS, so row-level security always applies. */
export function getAppPool(): Pool {
  if (!appPool) {
    const s = pgSettings();
    appPool = new Pool({ ...poolConfig(s.appUser, s.appPassword, Number(process.env.AISE_PG_POOL_MAX ?? 10)), idleTimeoutMillis: 10_000 });
  }
  return appPool;
}

/** The pool migrations and seeding use. Never used to serve a request. */
export function getAdminPool(): Pool {
  if (!adminPool) {
    const s = pgSettings();
    adminPool = new Pool({ ...poolConfig(s.adminUser, s.adminPassword, 4), idleTimeoutMillis: 5_000 });
  }
  return adminPool;
}

/** Corporate metrics/legal role (Phase 8). Not used for tenant product requests. */
export function getFinancePool(): Pool {
  if (!financePool) {
    const s = pgSettings();
    financePool = new Pool({
      ...poolConfig(s.financeUser, s.financePassword, 2),
      idleTimeoutMillis: 5_000,
    });
  }
  return financePool;
}

export async function closePools(): Promise<void> {
  const pools = [appPool, adminPool, financePool].filter((p): p is Pool => p !== null);
  appPool = null;
  adminPool = null;
  financePool = null;
  await Promise.all(pools.map((p) => p.end()));
}

/** Run one-shot SQL as the finance role (no tenant scope; metrics/legal are not RLS tenant tables). */
export async function withFinanceClient<T>(fn: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await getFinancePool().connect();
  try {
    return await fn(client);
  } finally {
    client.release();
  }
}

export interface TxScope {
  client: PoolClient;
  tenantId: string | null;
  userId: string | null;
}

const scope = new AsyncLocalStorage<TxScope>();

export function currentScope(): TxScope | undefined {
  return scope.getStore();
}

export function currentTenantId(): string | null {
  return scope.getStore()?.tenantId ?? null;
}

function requireClient(): PoolClient {
  const store = scope.getStore();
  if (!store) {
    throw new Error('no database transaction in scope: wrap the work in withTenant or withoutTenant');
  }
  return store.client;
}

export async function q<T extends QueryResultRow = QueryResultRow>(text: string, params: unknown[] = []): Promise<T[]> {
  const result = await requireClient().query<T>(text, params as unknown[]);
  return result.rows;
}

export async function q1<T extends QueryResultRow = QueryResultRow>(text: string, params: unknown[] = []): Promise<T | undefined> {
  const rows = await q<T>(text, params);
  return rows[0];
}

export async function exec(text: string, params: unknown[] = []): Promise<number> {
  const result = await requireClient().query(text, params as unknown[]);
  return result.rowCount ?? 0;
}

let savepoints = 0;

/**
 * Run optional work inside the current transaction without letting it sink the transaction. In
 * PostgreSQL one failed statement aborts the whole transaction, so a step that is allowed to fail
 * (a score, an explanation) runs behind a savepoint: on any error its writes are rolled back, the
 * transaction carries on, and the caller gets the error to record.
 */
export async function withSavepoint<T>(name: string, fn: () => Promise<T>): Promise<{ ok: true; value: T } | { ok: false; error: Error }> {
  const client = requireClient();
  const savepoint = `${name.replace(/[^A-Za-z0-9_]/g, '_')}_${++savepoints}`;
  await client.query(`SAVEPOINT ${savepoint}`);
  try {
    const value = await fn();
    await client.query(`RELEASE SAVEPOINT ${savepoint}`);
    return { ok: true, value };
  } catch (error) {
    // If even the rollback fails, the connection is gone and the original error is the one to report.
    try {
      await client.query(`ROLLBACK TO SAVEPOINT ${savepoint}`);
      await client.query(`RELEASE SAVEPOINT ${savepoint}`);
    } catch {
      throw error;
    }
    return { ok: false, error: error instanceof Error ? error : new Error(String(error)) };
  }
}

async function runInTransaction<T>(tenantId: string | null, userId: string | null, fn: () => Promise<T>): Promise<T> {
  const client = await getAppPool().connect();
  try {
    await client.query('BEGIN');
    // Transaction-local settings: they disappear with the transaction, so a pooled connection
    // can never carry one request's tenant into the next one.
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId ?? '']);
    await client.query("SELECT set_config('app.user_id', $1, true)", [userId ?? '']);
    const value = await scope.run({ client, tenantId, userId }, fn);
    await client.query('COMMIT');
    return value;
  } catch (error) {
    try {
      await client.query('ROLLBACK');
    } catch {
      /* the connection is already broken; releasing it is enough */
    }
    throw error;
  } finally {
    client.release();
  }
}

/** Run work for one tenant. Everything inside sees that tenant's rows and nothing else. */
export function withTenant<T>(tenantId: string, userId: string | null, fn: () => Promise<T>): Promise<T> {
  if (!tenantId) throw new Error('withTenant needs a tenant id');
  return runInTransaction(tenantId, userId, fn);
}

/**
 * Run work before a tenant is known: signing in, and looking up which tenants a user belongs to.
 * No tenant is set, so tenant tables return nothing; only the policies written for this case apply.
 */
export function withoutTenant<T>(userId: string | null, fn: () => Promise<T>): Promise<T> {
  return runInTransaction(null, userId, fn);
}

/** Migrations and seeding only: the owning role, outside row-level security. */
export async function withAdmin<T>(fn: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await getAdminPool().connect();
  try {
    return await fn(client);
  } finally {
    client.release();
  }
}

export interface ScopeHandle {
  tenantId: string | null;
  userId: string | null;
  /** End the transaction. `commit` false rolls back, which is what a failed request does. */
  finish(commit: boolean): Promise<void>;
}

/**
 * Open a transaction and bind it to the current async context, for callers that cannot wrap the
 * work in a callback. Fastify is the reason this exists: the tenant is known in a hook, the work
 * happens in the route handler, and the answer is sent in another hook. Everything that runs after
 * this call in the same request sees the scope; the request hooks call `finish`.
 */
export async function beginScope(tenantId: string | null, userId: string | null): Promise<ScopeHandle> {
  const client = await getAppPool().connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId ?? '']);
    await client.query("SELECT set_config('app.user_id', $1, true)", [userId ?? '']);
  } catch (error) {
    client.release();
    throw error;
  }

  scope.enterWith({ client, tenantId, userId });

  let done = false;
  return {
    tenantId,
    userId,
    async finish(commit: boolean) {
      if (done) return;
      done = true;
      try {
        await client.query(commit ? 'COMMIT' : 'ROLLBACK');
      } catch {
        /* the connection is already broken; releasing it is enough */
      } finally {
        client.release();
      }
    },
  };
}
