/**
 * Test harness for the Phase 0 database work.
 *
 * Tests run against a real PostgreSQL, because the thing under test is PostgreSQL behaviour: forced
 * row-level security, a role without BYPASSRLS, and a trigger that chains the audit log. A fake
 * would prove nothing. The server is the local one from `scripts/pg-dev.mjs` when nothing else is
 * listening, and any server the AISE_PG_* variables point at otherwise.
 */
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

process.env.AISE_PG_DATABASE = process.env.AISE_PG_TEST_DATABASE || 'spectra_test';

/** Artifacts are written to a throwaway folder, never into the working copy. */
export const artifactsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aisec-phase0-'));
process.env.ARTIFACTS_DIR = artifactsDir;

export interface TestTenant {
  tenantId: string;
  userId: string;
  slug: string;
  email: string;
  password: string;
}

let prepared = false;

/** Create the test database if it is missing, then bring the schema up to date. */
export async function prepareDatabase(): Promise<void> {
  if (prepared) return;
  const { Client } = await import('pg');
  const host = process.env.AISE_PG_HOST ?? '127.0.0.1';
  const port = Number(process.env.AISE_PG_PORT ?? 5433);
  const user = process.env.AISE_PG_ADMIN_USER ?? 'postgres';
  const password = process.env.AISE_PG_ADMIN_PASSWORD ?? 'postgres';
  const database = process.env.AISE_PG_DATABASE as string;

  const admin = new Client({ host, port, user, password, database: 'postgres' });
  await admin.connect();
  try {
    const { rows } = await admin.query('SELECT 1 FROM pg_database WHERE datname = $1', [database]);
    // UTF-8 like the hosted database: a cluster made with a Windows locale would otherwise default to WIN1252.
    if (!rows.length) {
      try {
        await admin.query(
          `CREATE DATABASE "${database}" ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0`,
        );
      } catch (error) {
        // Parallel test files can race the create; treat "already exists" as success.
        const code = (error as { code?: string } | null)?.code;
        if (code !== '23505') throw error;
      }
    }
  } finally {
    await admin.end();
  }

  const { migrate } = await import('../../src/db/migrate');
  await migrate();
  prepared = true;
}

/** A tenant with an owner, created the way the product creates one. */
export async function createTenant(prefix: string): Promise<TestTenant> {
  const { registerTenant } = await import('../../src/plugins/auth');
  const slug = `${prefix}-${randomUUID().slice(0, 8)}`;
  const email = `owner@${slug}.test`;
  const password = 'test-password-1';
  const { tenantId, userId } = await registerTenant({
    name: `Tenant ${slug}`,
    slug,
    ownerEmail: email,
    ownerPassword: password,
    ownerName: 'Owner',
  });
  return { tenantId, userId, slug, email, password };
}

/** Remove a tenant and everything that hangs off it, so repeated runs stay clean. */
export async function dropTenant(tenantId: string): Promise<void> {
  const { withAdmin } = await import('../../src/db/pg');
  await withAdmin(async (client) => {
    await client.query('DELETE FROM spectra.jobs WHERE tenant_id = $1', [tenantId]);
    await client.query('DELETE FROM spectra.audit_log WHERE tenant_id = $1', [tenantId]);
    await client.query('DELETE FROM spectra.tenants WHERE id = $1', [tenantId]);
  });
}

export async function closeDatabase(): Promise<void> {
  const { closePools } = await import('../../src/db/pg');
  await closePools();
}
