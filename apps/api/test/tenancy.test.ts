/**
 * T-P0-TEN: tenants cannot reach each other.
 *
 * Two tenants are created, each with its own project, finding, bundle and remediation session.
 * Then every way one tenant could ask for the other's data is tried: through the API with real
 * identifiers, through the database as the application role, with no tenant at all, and with a
 * token whose tenant has been deleted. A miss must look like "not found", never like "forbidden",
 * so that an identifier cannot be confirmed by the error it produces.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { artifactsDir, closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

type Mods = {
  pg: typeof import('../src/db/pg');
  audit: typeof import('../src/services/audit');
  pipeline: typeof import('../src/services/scan/pipeline');
};

let app: FastifyInstance;
let m: Mods;
let alpha: TestTenant;
let beta: TestTenant;
let alphaToken = '';
let betaToken = '';

/** Identifiers that belong to one tenant, for another tenant to try. */
interface Owned {
  projectId: string;
  findingId: string;
  bundleId: string;
  sessionId: string;
  /** Phase 1: a scan and one of its findings. */
  scanId: string;
  securityFindingId: string;
  /** The algorithm programme (P2): one entry of the sanitizer ledger. */
  sanitizerId: string;
  /** The API client: a collection with a saved request, an environment, a send, a collection run, an authorised host, an app run. */
  collectionId: string;
  savedRequestId: string;
  environmentId: string;
  requestRunId: string;
  collectionRunId: string;
  authorizedHostId: string;
  appRunId: string;
}
const owned: Record<string, Owned> = {};

const TENANT_TABLES = [
  'users',
  'projects',
  'findings',
  'fix_bundles',
  'verification_runs',
  'github_installations',
  'jobs',
  'remediation_sessions',
  'remediation_findings',
  'remediation_fixes',
  'api_tokens',
  'audit_log',
  // Phase 2: risk v2 per finding.
  'finding_risk',
  'finding_risk_history',
  // The API client (7 October 2026).
  'authorized_hosts',
  'request_collections',
  'request_folders',
  'saved_requests',
  'request_environments',
  'request_runs',
  'collection_runs',
  'app_run_sessions',
  // The algorithm programme: the gate's calls (P1), the sanitizer ledger and verdict memory (P2).
  'ai_calls',
  'sanitizer_ledger',
  'finding_signatures',
  'verdict_signatures',
  'verdict_suggestions',
  'verdict_labels',
  // Phase 2 Slice C: whether a vulnerable symbol is reachable from an entry point, per finding per scan.
  'reachability_result',
  // Phase 2 Slice D (migrations 0027–0030).
  'tenant_data_keys',
  'tenant_ai_policy',
  'triage_suggestion',
  'fix_attempt',
  'twin_run_reports',
  'repository_commits',
  'finding_ownership',
  'sla_policy',
  'sla_alert_deliveries',
  'tenant_integrations',
  'jira_issue_links',
  'slack_notification_deliveries',
  'billing_accounts',
  'developer_aliases',
  'billing_mrr_snapshots',
  // Phases 3–8 (migrations 0031–0038).
  'openapi_specs',
  'edgemap_verdicts',
  'edgemap_drift_events',
  'ingest_keys',
  'runtime_alerts',
  'alert_entities',
  'alert_suppressions',
  'route_pulse_baselines',
  'entities',
  'entity_edges',
  'incidents',
  'incident_alerts',
  'incident_feedback',
  'entity_anti_edges',
  'agent_runs',
  'tool_calls',
  'approval_requests',
  'playbook_versions',
  'playbook_executions',
  'change_records',
  'protected_targets',
  'response_settings',
  'sessions',
  'user_mfa',
  'verified_domains',
  'identity_providers',
  'scim_tokens',
  'teams',
  'team_members',
  'custom_roles',
  'role_bindings',
  'partner_delegations',
  'audit_exports',
  'audit_anchors',
  'runners',
  'runner_tokens',
];

/** Phase 2 reference data: the same for every tenant, read by the application and never written by it. */
const SHARED_READ_ONLY = [
  'advisory',
  'advisory_affected',
  'vulnerable_symbol',
  'package_import_name',
  'epss_score',
  'epss_latest',
  'kev_entry',
  'feed_import',
];

async function seedTenant(t: TestTenant): Promise<Owned> {
  const { withTenant, exec } = m.pg;
  const now = new Date().toISOString();
  const ids = {
    projectId: `p-${t.slug}`,
    findingId: `f-${t.slug}`,
    bundleId: `b-${t.slug}`,
    sessionId: `s-${t.slug}`,
    scanId: '',
    securityFindingId: '',
    sanitizerId: `san-${t.slug}`,
    collectionId: `apic-col-${t.slug}`,
    savedRequestId: `apic-req-${t.slug}`,
    environmentId: `apic-env-${t.slug}`,
    requestRunId: `apic-run-${t.slug}`,
    collectionRunId: `apic-crun-${t.slug}`,
    authorizedHostId: `apic-host-${t.slug}`,
    appRunId: `apic-app-${t.slug}`,
  };

  await withTenant(t.tenantId, t.userId, async () => {
    await exec(
      `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, original_artifact_key, created_at, updated_at)
       VALUES ($1, $2, $3, 'upload', 'folder_bundle', 'node', 'react', $4, $5, $5)`,
      [ids.projectId, t.tenantId, `${t.slug} app`, `${t.tenantId}/${ids.projectId}/original.zip`, now]
    );
    await exec(
      `INSERT INTO findings (id, tenant_id, project_id, delivery_mode, type, severity, cwe_id, title, description,
                             file, line, stack_backend, stack_frontend, source, status, created_at, updated_at)
       VALUES ($1, $2, $3, 'folder_bundle', 'sql_injection', 'high', 'CWE-89', 'Injected query',
               'User input reaches the query text.', 'src/app.js', 12, 'node', 'react', 'sast', 'open', $4, $4)`,
      [ids.findingId, t.tenantId, ids.projectId, now]
    );
    // A real file on disk, so that downloading a bundle of one's own is a working control.
    const fixedKey = `${t.tenantId}/${ids.projectId}/fixed.zip`;
    const changelogKey = `${t.tenantId}/${ids.projectId}/CHANGELOG.md`;
    for (const [key, body] of [[fixedKey, 'zip-bytes'], [changelogKey, '# changes']] as const) {
      const abs = path.join(artifactsDir, key);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, body);
    }
    await exec(
      `INSERT INTO fix_bundles (id, tenant_id, project_id, original_artifact_key, fixed_artifact_key, changelog_key,
                                files_changed_json, expires_at, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, '[]', $7, $8)`,
      [
        ids.bundleId,
        t.tenantId,
        ids.projectId,
        `${t.tenantId}/${ids.projectId}/original.zip`,
        fixedKey,
        changelogKey,
        new Date(Date.now() + 86_400_000).toISOString(),
        now,
      ]
    );
    await exec(
      `INSERT INTO remediation_sessions (id, tenant_id, project_id, stage, created_by, created_at, updated_at)
       VALUES ($1, $2, $3, 'analyzed', $4, $5, $5)`,
      [ids.sessionId, t.tenantId, ids.projectId, t.userId, now]
    );

    // The API client's rows: one of everything that has an id a route takes.
    await exec(`INSERT INTO authorized_hosts (id, tenant_id, host, note, added_by, added_at) VALUES ($1, $2, $3, '', $4, $5)`, [ids.authorizedHostId, t.tenantId, `${t.slug}.lab.example`, t.userId, now]);
    await exec(
      `INSERT INTO request_collections (id, tenant_id, project_id, name, description, variables, auth, source_format, created_by, created_at, updated_at)
       VALUES ($1, $2, $3, 'Smoke', '', '[]'::jsonb, '{"type":"noauth"}'::jsonb, 'manual', $4, $5, $5)`,
      [ids.collectionId, t.tenantId, ids.projectId, t.userId, now]
    );
    await exec(
      `INSERT INTO saved_requests (id, tenant_id, collection_id, folder_id, name, position, method, url, query, headers, body, auth, checks, description, created_by, created_at, updated_at)
       VALUES ($1, $2, $3, NULL, 'Health', 0, 'GET', 'http://localhost:4000/health', '[]'::jsonb, '[]'::jsonb, '{"mode":"none"}'::jsonb, '{"type":"inherit"}'::jsonb, '[]'::jsonb, '', $4, $5, $5)`,
      [ids.savedRequestId, t.tenantId, ids.collectionId, t.userId, now]
    );
    await exec(
      `INSERT INTO request_environments (id, tenant_id, project_id, name, variables, created_by, created_at, updated_at) VALUES ($1, $2, $3, 'local', '[{"key":"baseUrl","value":"http://localhost:4000"}]'::jsonb, $4, $5, $5)`,
      [ids.environmentId, t.tenantId, ids.projectId, t.userId, now]
    );
    await exec(
      `INSERT INTO request_runs (id, tenant_id, project_id, saved_request_id, collection_id, target_kind, method, url, request, response, status_code, duration_ms, outcome, checks, created_by, created_at)
       VALUES ($1, $2, $3, $4, $5, 'loopback', 'GET', 'http://localhost:4000/health', '{"headers":[],"body":{"kind":"none","bytes":0,"truncated":false,"contentType":null}}'::jsonb, NULL, 200, 3, 'ok', '[]'::jsonb, $6, $7)`,
      [ids.requestRunId, t.tenantId, ids.projectId, ids.savedRequestId, ids.collectionId, t.userId, now]
    );
    await exec(
      `INSERT INTO collection_runs (id, tenant_id, project_id, collection_id, status, totals, items, started_by, started_at, finished_at) VALUES ($1, $2, $3, $4, 'done', '{}'::jsonb, '[]'::jsonb, $5, $6, $6)`,
      [ids.collectionRunId, t.tenantId, ids.projectId, ids.collectionId, t.userId, now]
    );
    await exec(
      `INSERT INTO app_run_sessions (id, tenant_id, project_id, runner, status, last_activity_at, started_by, started_at, stopped_at, stop_reason) VALUES ($1, $2, $3, 'container', 'stopped', $4, $5, $4, $4, 'user')`,
      [ids.appRunId, t.tenantId, ids.projectId, now, t.userId]
    );
  });

  // A Phase 1 scan, so the security routes have something of this tenant's to ask for.
  const summary = await withTenant(t.tenantId, t.userId, () =>
    m.pipeline.runScan({
      tenantId: t.tenantId,
      projectId: ids.projectId,
      projectName: t.slug,
      commitSha: 'a'.repeat(40),
      trigger: 'manual',
      isDefaultBranch: true,
      files: {
        'src/server.js':
          "const express = require('express');\nconst app = express();\napp.get('/u', (req, res) => {\n  const id = req.query.id;\n  db.query('SELECT * FROM users WHERE id = ' + id);\n});\n",
      },
      actorUserId: t.userId,
    })
  );
  ids.scanId = summary.scan.id;
  const stored = await withTenant(t.tenantId, t.userId, async () => {
    const { listFindings } = await import('../src/services/scan/store');
    return listFindings(t.tenantId, { projectId: ids.projectId });
  });
  ids.securityFindingId = stored[0]?.id ?? '';

  // P2: one inferred sanitizer of the project, as the Python ledger would have written it.
  await withTenant(t.tenantId, t.userId, () =>
    exec(
      `INSERT INTO sanitizer_ledger (id, tenant_id, project_id, fn_hash, name, owner, arity, language, path, line_start, line_end, classes, status, ledger_version, first_seen_at, last_seen_at)
       VALUES ($1, $2, $3, $4, 'esc', NULL, 1, 'javascript', 'lib/clean.js', 5, 7, '{"xss": {"score": 0.86, "evidence": ["calls &amp;"]}}'::jsonb, 'inferred', 'tenancy-test', $5, $5)`,
      [ids.sanitizerId, t.tenantId, ids.projectId, `hash-${t.slug}`, now]
    )
  );

  return ids;
}

async function signIn(t: TestTenant): Promise<string> {
  const res = await app.inject({
    method: 'POST',
    url: '/auth/login',
    payload: { email: t.email, password: t.password },
  });
  assert.equal(res.statusCode, 200, res.body);
  return JSON.parse(res.body).token as string;
}

before(async () => {
  await prepareDatabase();
  m = {
    pg: await import('../src/db/pg'),
    audit: await import('../src/services/audit'),
    pipeline: await import('../src/services/scan/pipeline'),
  };
  const { buildApp } = await import('../src/app');
  app = await buildApp({ logger: false });

  alpha = await createTenant('alpha');
  beta = await createTenant('beta');
  owned.alpha = await seedTenant(alpha);
  owned.beta = await seedTenant(beta);
  alphaToken = await signIn(alpha);
  betaToken = await signIn(beta);
});

after(async () => {
  await app?.close();
  if (alpha) await dropTenant(alpha.tenantId);
  if (beta) await dropTenant(beta.tenantId);
  await closeDatabase();
});

describe('T-P0-TEN-01 the database is set up to keep tenants apart', () => {
  test('every tenant-owned table has row-level security, forced even for the table owner', async () => {
    const rows = await m.pg.withAdmin(async (client) =>
      (
        await client.query<{ relname: string; relrowsecurity: boolean; relforcerowsecurity: boolean }>(
          `SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'spectra' AND c.relkind IN ('r', 'p')`
        )
      ).rows
    );
    const byName = new Map(rows.map((r) => [r.relname, r]));

    for (const table of [...TENANT_TABLES, 'tenants']) {
      const row = byName.get(table);
      assert.ok(row, `${table} exists`);
      assert.equal(row!.relrowsecurity, true, `${table} has row-level security`);
      assert.equal(row!.relforcerowsecurity, true, `${table} forces it`);
    }
  });

  test('the check is worth something: removing the protection from one table makes it fail', async () => {
    // Done inside a transaction that is rolled back, so the schema is never left weakened.
    const seen = await m.pg.withAdmin(async (client) => {
      await client.query('BEGIN');
      try {
        await client.query('ALTER TABLE spectra.findings NO FORCE ROW LEVEL SECURITY');
        const row = (
          await client.query<{ relforcerowsecurity: boolean }>(
            `SELECT c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'spectra' AND c.relname = 'findings'`
          )
        ).rows[0];
        return row.relforcerowsecurity;
      } finally {
        await client.query('ROLLBACK');
      }
    });
    assert.equal(seen, false, 'the catalogue check notices the weakened table');

    const restored = await m.pg.withAdmin(async (client) =>
      (
        await client.query<{ relforcerowsecurity: boolean }>(
          `SELECT c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'spectra' AND c.relname = 'findings'`
        )
      ).rows[0].relforcerowsecurity
    );
    assert.equal(restored, true, 'and the schema is back as it was');
  });

  test('the application role can neither bypass row-level security nor act as superuser', async () => {
    const role = await m.pg.withAdmin(async (client) =>
      (
        await client.query<{ rolbypassrls: boolean; rolsuper: boolean; rolcreatedb: boolean }>(
          'SELECT rolbypassrls, rolsuper, rolcreatedb FROM pg_roles WHERE rolname = $1',
          [process.env.AISE_PG_APP_USER ?? 'aise_app']
        )
      ).rows[0]
    );
    assert.deepEqual(role, { rolbypassrls: false, rolsuper: false, rolcreatedb: false });
  });

  test('the audit log can be read and appended by the application, never changed or deleted', async () => {
    const grants = await m.pg.withAdmin(async (client) =>
      (
        await client.query<{ privilege_type: string }>(
          `SELECT privilege_type FROM information_schema.role_table_grants
            WHERE table_schema = 'spectra' AND table_name = 'audit_log' AND grantee = $1`,
          [process.env.AISE_PG_APP_USER ?? 'aise_app']
        )
      ).rows.map((r) => r.privilege_type).sort()
    );
    assert.deepEqual(grants, ['INSERT', 'SELECT']);
  });

  test('T-P0-TEN-09 no table with a tenant_id is left without forced row-level security', async () => {
    const unprotected = await m.pg.withAdmin(async (client) =>
      (
        await client.query<{ relname: string }>(
          `SELECT c.relname
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'spectra' AND c.relkind IN ('r', 'p')
              AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped)
              AND NOT (c.relrowsecurity AND c.relforcerowsecurity)
            ORDER BY c.relname`
        )
      ).rows.map((r) => r.relname)
    );
    assert.deepEqual(unprotected, [], 'every tenant table found in the catalogue, not only the ones listed here');
  });

  test('the shared advisory and exploit-feed tables are read-only for the application', async () => {
    const rows = await m.pg.withAdmin(async (client) =>
      (
        await client.query<{ table_name: string; privileges: string[] }>(
          `SELECT table_name, array_agg(privilege_type::text ORDER BY privilege_type) AS privileges
             FROM information_schema.role_table_grants
            WHERE table_schema = 'spectra' AND grantee = $1 AND table_name = ANY($2)
            GROUP BY table_name`,
          [process.env.AISE_PG_APP_USER ?? 'aise_app', SHARED_READ_ONLY]
        )
      ).rows
    );
    const byTable = new Map(rows.map((r) => [r.table_name, r.privileges]));
    for (const table of SHARED_READ_ONLY) assert.deepEqual(byTable.get(table), ['SELECT'], `${table} is read-only`);
  });

  test('risk history can be read and appended by the application, never changed or deleted', async () => {
    const grants = await m.pg.withAdmin(async (client) =>
      (
        await client.query<{ privilege_type: string }>(
          `SELECT privilege_type FROM information_schema.role_table_grants
            WHERE table_schema = 'spectra' AND table_name = 'finding_risk_history' AND grantee = $1`,
          [process.env.AISE_PG_APP_USER ?? 'aise_app']
        )
      ).rows.map((r) => r.privilege_type).sort()
    );
    assert.deepEqual(grants, ['INSERT', 'SELECT']);
  });
});

describe('T-P0-TEN-02 direct database access stays inside one tenant', () => {
  test('a query for another tenant\'s row comes back empty', async () => {
    await m.pg.withTenant(alpha.tenantId, alpha.userId, async () => {
      const mine = await m.pg.q('SELECT id FROM projects WHERE id = $1', [owned.alpha.projectId]);
      const theirs = await m.pg.q('SELECT id FROM projects WHERE id = $1', [owned.beta.projectId]);
      assert.equal(mine.length, 1);
      assert.equal(theirs.length, 0, 'the other tenant\'s project is not visible');

      const everything = await m.pg.q<{ tenant_id: string }>('SELECT tenant_id FROM findings');
      assert.ok(everything.every((r) => r.tenant_id === alpha.tenantId), 'only this tenant\'s findings are returned');
    });
  });

  test('updating and deleting another tenant\'s row changes nothing', async () => {
    await m.pg.withTenant(alpha.tenantId, alpha.userId, async () => {
      const updated = await m.pg.exec('UPDATE findings SET status = $1 WHERE id = $2', ['dismissed', owned.beta.findingId]);
      const deleted = await m.pg.exec('DELETE FROM projects WHERE id = $1', [owned.beta.projectId]);
      assert.equal(updated, 0);
      assert.equal(deleted, 0);
    });

    await m.pg.withTenant(beta.tenantId, beta.userId, async () => {
      const row = await m.pg.q1<{ status: string }>('SELECT status FROM findings WHERE id = $1', [owned.beta.findingId]);
      assert.equal(row?.status, 'open', 'the row is untouched');
    });
  });

  test('writing a row for another tenant is refused', async () => {
    await assert.rejects(
      () =>
        m.pg.withTenant(alpha.tenantId, alpha.userId, async () => {
          await m.pg.exec(
            `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, created_at, updated_at)
             VALUES ('sneaky', $1, 'planted', 'upload', 'folder_bundle', 'node', 'react', $2, $2)`,
            [beta.tenantId, new Date().toISOString()]
          );
        }),
      /row-level security/i
    );
  });

  test('a transaction with no tenant sees nothing at all', async () => {
    await m.pg.withoutTenant(null, async () => {
      const projects = await m.pg.q('SELECT id FROM projects');
      const findings = await m.pg.q('SELECT id FROM findings');
      const tenants = await m.pg.q('SELECT id FROM tenants');
      assert.deepEqual([projects.length, findings.length, tenants.length], [0, 0, 0]);
    });
  });

  test('two tenants working at the same time keep their own rows', async () => {
    const [a, b] = await Promise.all([
      m.pg.withTenant(alpha.tenantId, alpha.userId, async () => {
        const rows = await m.pg.q<{ tenant_id: string }>('SELECT tenant_id FROM projects');
        await new Promise((r) => setTimeout(r, 25));
        const again = await m.pg.q<{ tenant_id: string }>('SELECT tenant_id FROM projects');
        return [...rows, ...again].map((r) => r.tenant_id);
      }),
      m.pg.withTenant(beta.tenantId, beta.userId, async () => {
        const rows = await m.pg.q<{ tenant_id: string }>('SELECT tenant_id FROM projects');
        await new Promise((r) => setTimeout(r, 10));
        const again = await m.pg.q<{ tenant_id: string }>('SELECT tenant_id FROM projects');
        return [...rows, ...again].map((r) => r.tenant_id);
      }),
    ]);
    assert.ok(a.length && a.every((id) => id === alpha.tenantId), 'first tenant saw only its own rows');
    assert.ok(b.length && b.every((id) => id === beta.tenantId), 'second tenant saw only its own rows');
  });
});

describe('T-P0-TEN-03 the API answers 404 for another tenant\'s identifiers', () => {
  const cases: Array<{ name: string; method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE'; url: (o: Owned) => string; payload?: unknown }> = [
    { name: 'project', method: 'GET', url: (o) => `/projects/${o.projectId}` },
    { name: 'remediation graph', method: 'GET', url: (o) => `/projects/${o.projectId}/remediation-graph` },
    { name: 'finding', method: 'GET', url: (o) => `/findings/${o.findingId}` },
    { name: 'bundle', method: 'GET', url: (o) => `/bundles/${o.bundleId}` },
    { name: 'bundle download', method: 'GET', url: (o) => `/bundles/${o.bundleId}/download` },
    { name: 'remediation session', method: 'GET', url: (o) => `/remediation/sessions/${o.sessionId}` },
    { name: 'remediation changes', method: 'GET', url: (o) => `/remediation/sessions/${o.sessionId}/changes` },
    { name: 'project rename', method: 'PATCH', url: (o) => `/projects/${o.projectId}`, payload: { name: 'renamed' } },
    { name: 'scan', method: 'POST', url: (o) => `/projects/${o.projectId}/scan` },
    { name: 'approve', method: 'POST', url: (o) => `/remediation/sessions/${o.sessionId}/approve`, payload: {} },
    { name: 'security scan', method: 'GET', url: (o) => `/security/scans/${o.scanId}` },
    { name: 'security finding', method: 'GET', url: (o) => `/security/findings/${o.securityFindingId}` },
    {
      name: 'security finding status',
      method: 'PATCH',
      url: (o) => `/security/findings/${o.securityFindingId}/status`,
      payload: { status: 'confirmed' },
    },
    { name: 'security scan of a project', method: 'POST', url: (o) => `/security/projects/${o.projectId}/scan`, payload: {} },
    // Phase 2: a finding's priority and a project's criticality.
    { name: 'security finding priority', method: 'GET', url: (o) => `/security/findings/${o.securityFindingId}/risk` },
    // Phase 2 Slice C: the reachability of a finding (the source of its hops is covered below, behind the flag).
    { name: 'reachability of a finding', method: 'GET', url: (o) => `/security/findings/${o.securityFindingId}/reachability` },
    { name: 'project criticality', method: 'PUT', url: (o) => `/projects/${o.projectId}/criticality`, payload: { criticality: 3 } },
    // The API client (7 October 2026).
    { name: 'api client collection', method: 'GET', url: (o) => `/api-client/collections/${o.collectionId}` },
    { name: 'api client collection export', method: 'GET', url: (o) => `/api-client/collections/${o.collectionId}/export` },
    { name: 'api client collection rename', method: 'PATCH', url: (o) => `/api-client/collections/${o.collectionId}`, payload: { name: 'renamed' } },
    { name: 'api client saved request', method: 'PATCH', url: (o) => `/api-client/requests/${o.savedRequestId}`, payload: { name: 'renamed' } },
    { name: 'api client environment export', method: 'GET', url: (o) => `/api-client/environments/${o.environmentId}/export` },
    { name: 'api client history entry', method: 'GET', url: (o) => `/api-client/history/${o.requestRunId}` },
    { name: 'api client collection run', method: 'GET', url: (o) => `/api-client/collection-runs/${o.collectionRunId}` },
    { name: 'api client authorised host', method: 'DELETE', url: (o) => `/api-client/targets/${o.authorizedHostId}` },
    // The algorithm programme (P2, 22 October 2026).
    { name: 'verdict suggestion', method: 'GET', url: (o) => `/security/findings/${o.securityFindingId}/suggestion` },
    { name: 'verdict disagree', method: 'POST', url: (o) => `/security/findings/${o.securityFindingId}/suggestion/disagree`, payload: {} },
    { name: 'sanitizer decision', method: 'PUT', url: (o) => `/security/sanitizers/${o.sanitizerId}`, payload: { status: 'confirmed' } },
    // GitHub: downloading a connected repository, and a delivery opened as a pull request (30 November 2026).
    { name: 'github sync', method: 'POST', url: (o) => `/github/projects/${o.projectId}/sync`, payload: {} },
    { name: 'fix pull request', method: 'POST', url: (o) => `/remediation/sessions/${o.sessionId}/pull-request`, payload: {} },
  ];

  for (const c of cases) {
    test(`${c.name} belonging to another tenant is not found`, async () => {
      const res = await app.inject({
        method: c.method,
        url: c.url(owned.beta),
        headers: { authorization: `Bearer ${alphaToken}` },
        payload: c.payload as never,
      });
      assert.equal(res.statusCode, 404, `${c.name}: ${res.statusCode} ${res.body}`);
      assert.doesNotMatch(res.body, /forbidden/i, 'the answer never confirms the identifier exists');
    });

    test(`${c.name} belonging to the caller is reachable`, async () => {
      const res = await app.inject({
        method: c.method,
        url: c.url(owned.beta),
        headers: { authorization: `Bearer ${betaToken}` },
        payload: c.payload as never,
      });
      assert.notEqual(res.statusCode, 404, `${c.name}: own resource answered 404 (${res.body})`);
    });
  }

  test('the source of a hop belonging to another tenant is not found; the caller gets its own (flag on)', async () => {
    const previous = process.env.ALG_REACH_ENABLED;
    process.env.ALG_REACH_ENABLED = 'true';
    try {
      const { projectSourceRoot } = await import('../src/services/reach/read');
      const dir = projectSourceRoot(beta.tenantId, owned.beta.projectId);
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, 'app.py'), 'def handler():\n    return 1\n');
      const url = `/security/projects/${owned.beta.projectId}/source?path=app.py`;

      const stolen = await app.inject({ method: 'GET', url, headers: { authorization: `Bearer ${alphaToken}` } });
      assert.equal(stolen.statusCode, 404, stolen.body);
      assert.doesNotMatch(stolen.body, /forbidden/i);

      const own = await app.inject({ method: 'GET', url, headers: { authorization: `Bearer ${betaToken}` } });
      assert.equal(own.statusCode, 200, own.body);
      assert.match(JSON.parse(own.body).text, /def handler/);
    } finally {
      if (previous === undefined) delete process.env.ALG_REACH_ENABLED;
      else process.env.ALG_REACH_ENABLED = previous;
    }
  });

  test('a tenant only ever lists its own findings and projects', async () => {
    const findings = await app.inject({ method: 'GET', url: '/findings', headers: { authorization: `Bearer ${alphaToken}` } });
    const projects = await app.inject({ method: 'GET', url: '/projects', headers: { authorization: `Bearer ${alphaToken}` } });
    const ids = JSON.parse(findings.body).findings.map((f: { id: string }) => f.id);
    const projectIds = JSON.parse(projects.body).projects.map((p: { id: string }) => p.id);
    assert.ok(ids.includes(owned.alpha.findingId));
    assert.ok(!ids.includes(owned.beta.findingId));
    assert.ok(!projectIds.includes(owned.beta.projectId));
  });

  test('a request with no credentials is refused before any query runs', async () => {
    const res = await app.inject({ method: 'GET', url: '/findings' });
    assert.equal(res.statusCode, 401);
  });

  test('a tenant cannot name another tenant in a request body', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/verify',
      headers: { authorization: `Bearer ${alphaToken}` },
      payload: { projectId: owned.beta.projectId, findingId: owned.beta.findingId, previewUrl: 'https://preview.test/fixed' },
    });
    assert.equal(res.statusCode, 400, res.body);
    assert.match(JSON.parse(res.body).error, /not found/i);
  });

  test("a send naming another tenant's project is not found, and nothing is sent", async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api-client/send',
      headers: { authorization: `Bearer ${alphaToken}` },
      payload: { projectId: owned.beta.projectId, request: { method: 'GET', url: 'http://localhost:4000/health' } },
    });
    assert.equal(res.statusCode, 404, res.body);
    const own = await app.inject({
      method: 'POST',
      url: '/api-client/send',
      headers: { authorization: `Bearer ${betaToken}` },
      payload: { projectId: owned.beta.projectId, request: { method: 'GET', url: 'https://nobody-authorised.example/' } },
    });
    assert.equal(own.statusCode, 403, 'the own project is found; the host is what is refused');
  });
});

describe('T-P0-TEN-04 credentials carry the tenant', () => {
  test('an API token works for its own tenant and not for another', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/auth/tokens',
      headers: { authorization: `Bearer ${alphaToken}` },
      payload: { name: 'ci', role: 'viewer' },
    });
    assert.equal(created.statusCode, 201, created.body);
    const secret = JSON.parse(created.body).token as string;
    assert.match(secret, /^aise_[0-9a-f]{48}$/);

    const mine = await app.inject({ method: 'GET', url: `/findings/${owned.alpha.findingId}`, headers: { authorization: `Bearer ${secret}` } });
    assert.equal(mine.statusCode, 200, mine.body);

    const theirs = await app.inject({ method: 'GET', url: `/findings/${owned.beta.findingId}`, headers: { authorization: `Bearer ${secret}` } });
    assert.equal(theirs.statusCode, 404);
  });

  test('a revoked token stops working', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/auth/tokens',
      headers: { authorization: `Bearer ${alphaToken}` },
      payload: { name: 'short lived', role: 'viewer' },
    });
    const { id, token } = JSON.parse(created.body) as { id: string; token: string };
    const before = await app.inject({ method: 'GET', url: '/posture', headers: { authorization: `Bearer ${token}` } });
    assert.equal(before.statusCode, 200);

    const revoked = await app.inject({ method: 'DELETE', url: `/auth/tokens/${id}`, headers: { authorization: `Bearer ${alphaToken}` } });
    assert.equal(revoked.statusCode, 200);

    const after = await app.inject({ method: 'GET', url: '/posture', headers: { authorization: `Bearer ${token}` } });
    assert.equal(after.statusCode, 401);
  });

  test('an expired token is refused', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/auth/tokens',
      headers: { authorization: `Bearer ${alphaToken}` },
      payload: { name: 'expired', role: 'viewer', expiresAt: new Date(Date.now() - 1000).toISOString() },
    });
    const { token } = JSON.parse(created.body) as { token: string };
    const res = await app.inject({ method: 'GET', url: '/posture', headers: { authorization: `Bearer ${token}` } });
    assert.equal(res.statusCode, 401);
  });

  test('a token whose tenant was deleted is refused', async () => {
    const doomed = await createTenant('doomed');
    const session = await signIn(doomed);
    const created = await app.inject({
      method: 'POST',
      url: '/auth/tokens',
      headers: { authorization: `Bearer ${session}` },
      payload: { name: 'orphan', role: 'viewer' },
    });
    const { token } = JSON.parse(created.body) as { token: string };
    assert.equal((await app.inject({ method: 'GET', url: '/posture', headers: { authorization: `Bearer ${token}` } })).statusCode, 200);

    await dropTenant(doomed.tenantId);

    const res = await app.inject({ method: 'GET', url: '/posture', headers: { authorization: `Bearer ${token}` } });
    assert.equal(res.statusCode, 401, 'the token went with the tenant');
  });

  test('a session for a deleted tenant can no longer read anything', async () => {
    const doomed = await createTenant('vanishing');
    const session = await signIn(doomed);
    await dropTenant(doomed.tenantId);

    const res = await app.inject({ method: 'GET', url: '/findings', headers: { authorization: `Bearer ${session}` } });
    // Phase 7 session binding: deleted tenant cascades sessions → JWT sid is inactive → 401.
    assert.equal(res.statusCode, 401, 'deleted-tenant session must not keep reading');
  });

  test('a tampered session is refused', async () => {
    const tampered = `${alphaToken.slice(0, -2)}xy`;
    const res = await app.inject({ method: 'GET', url: '/findings', headers: { authorization: `Bearer ${tampered}` } });
    assert.equal(res.statusCode, 401);
  });

  test('a viewer may read but not create tokens', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/auth/tokens',
      headers: { authorization: `Bearer ${alphaToken}` },
      payload: { name: 'read only', role: 'viewer' },
    });
    const { token } = JSON.parse(created.body) as { token: string };

    const read = await app.inject({ method: 'GET', url: '/findings', headers: { authorization: `Bearer ${token}` } });
    assert.equal(read.statusCode, 200);

    const write = await app.inject({
      method: 'POST',
      url: '/auth/tokens',
      headers: { authorization: `Bearer ${token}` },
      payload: { name: 'escalation', role: 'owner' },
    });
    assert.equal(write.statusCode, 403, 'a viewer cannot mint tokens');
  });
});
