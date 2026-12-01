import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import AdmZip from 'adm-zip';
import type { FastifyInstance } from 'fastify';
import { multipart } from './fixtures/makeZip';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

process.env.AI_TRIAGE_ENABLED = 'false';
process.env.AI_EXPLAIN_ENABLED = 'false';
process.env.AI_PYTHON_ENABLED = 'false';
process.env.AI_PROVIDER = 'null';

let app: FastifyInstance;
let tenantA: TestTenant;
let tenantB: TestTenant;
let tokenA = '';
let tokenB = '';
let devTokenA = '';

async function signIn(t: TestTenant): Promise<string> {
  const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
  assert.equal(res.statusCode, 200, res.body);
  return JSON.parse(res.body).token as string;
}

before(async () => {
  await prepareDatabase();
  const { buildApp } = await import('../src/app');
  const { withAdmin } = await import('../src/db/pg');
  const bcrypt = (await import('bcryptjs')).default;

  app = await buildApp({ logger: false });
  tenantA = await createTenant('comp-a');
  tenantB = await createTenant('comp-b');
  tokenA = await signIn(tenantA);
  tokenB = await signIn(tenantB);

  // Create a developer in Tenant A (does NOT have audit.read capability)
  const devEmail = `dev@${tenantA.slug}.test`;
  // Made for each run, so no fixed password sits in the repository.
  const devPass = `dev-${crypto.randomBytes(9).toString('hex')}`;
  const hash = await bcrypt.hash(devPass, 4);
  await withAdmin((c) =>
    c.query(
      `INSERT INTO spectra.users (id, tenant_id, email, name, password_hash, role, created_at)
       VALUES ($1, $2, $3, 'Dev', $4, 'developer', $5)`,
      [`u-dev-${tenantA.slug}`, tenantA.tenantId, devEmail, hash, new Date().toISOString()]
    )
  );
  const devLogin = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: devEmail, password: devPass } });
  assert.equal(devLogin.statusCode, 200, devLogin.body);
  devTokenA = JSON.parse(devLogin.body).token as string;
});

after(async () => {
  await app?.close();
  if (tenantA) await dropTenant(tenantA.tenantId);
  if (tenantB) await dropTenant(tenantB.tenantId);
  await closeDatabase();
});

describe('SOC 2 & ISO 27001 compliance evidence mapping and summary endpoint', () => {
  test('doc starts with mandatory non-certification notice', () => {
    const doc = fs.readFileSync(path.resolve(__dirname, '../../../docs/compliance/soc2-iso27001-mapping.md'), 'utf8');
    const firstLine = doc.split(/\r?\n/)[0];
    assert.equal(firstLine, 'Evidence mapping for review. SPECTRA is not certified or audited.');
    for (const id of ['CC6.1', 'CC6.2', 'CC6.3', 'CC7.2', 'CC8.1', 'A.5.15', 'A.8.9', 'A.8.25', 'A.8.28', 'A.8.32']) {
      assert.ok(doc.includes(id), `mapping doc covers ${id}`);
    }
  });

  test('enforces audit.read RBAC, verifies audit chain, and reports live tenant-isolated evidence counts', async () => {
    // 1. Developer role (lacks audit.read) is refused with 403
    const forbidden = await app.inject({ method: 'GET', url: '/audit/compliance-summary', headers: { authorization: `Bearer ${devTokenA}` } });
    assert.equal(forbidden.statusCode, 403);

    // 2. Upload + scan + remediate + issue/revoke API token in Tenant A
    const zip = new AdmZip();
    zip.addFile(
      'package.json',
      Buffer.from(JSON.stringify({ name: 'comp-demo', version: '1.0.0', dependencies: { lodash: '4.17.20' } }), 'utf8')
    );
    zip.addFile(
      'package-lock.json',
      Buffer.from(
        JSON.stringify({
          name: 'comp-demo',
          lockfileVersion: 3,
          packages: { '': { name: 'comp-demo', version: '1.0.0' }, 'node_modules/lodash': { version: '4.17.20' } },
        }),
        'utf8'
      )
    );
    zip.addFile('server.js', Buffer.from("app.get('/u', (req, res) => db.collection('users').find(req.query));\n", 'utf8'));

    const { payload, headers } = multipart([{ name: 'file', filename: 'comp-demo.zip', data: zip.toBuffer() }]);
    const up = await app.inject({ method: 'POST', url: '/projects/upload', headers: { ...headers, authorization: `Bearer ${tokenA}` }, payload });
    assert.equal(up.statusCode, 200, up.body);
    const projectId = JSON.parse(up.body).project.id as string;

    const scanRes = await app.inject({
      method: 'POST',
      url: `/security/projects/${projectId}/scan`,
      headers: { authorization: `Bearer ${tokenA}` },
      payload: { commitSha: crypto.randomBytes(20).toString('hex') },
    });
    assert.equal(scanRes.statusCode, 201, scanRes.body);

    const tok1 = await app.inject({ method: 'POST', url: '/auth/tokens', headers: { authorization: `Bearer ${tokenA}` }, payload: { name: 'ci-active', role: 'security_analyst' } });
    assert.equal(tok1.statusCode, 201, tok1.body);
    const tok2 = await app.inject({ method: 'POST', url: '/auth/tokens', headers: { authorization: `Bearer ${tokenA}` }, payload: { name: 'ci-revoked', role: 'viewer' } });
    assert.equal(tok2.statusCode, 201, tok2.body);
    const tok2Id = JSON.parse(tok2.body).id as string;
    const rev = await app.inject({ method: 'DELETE', url: `/auth/tokens/${tok2Id}`, headers: { authorization: `Bearer ${tokenA}` } });
    assert.equal(rev.statusCode, 200, rev.body);

    // 3. Query compliance summary for Tenant A
    const resA = await app.inject({ method: 'GET', url: '/audit/compliance-summary', headers: { authorization: `Bearer ${tokenA}` } });
    assert.equal(resA.statusCode, 200, resA.body);
    const sumA = JSON.parse(resA.body);
    assert.equal(sumA.disclaimer, 'Evidence mapping for review. SPECTRA is not certified or audited.');
    assert.equal(sumA.auditChain.ok, true);
    assert.ok(sumA.auditChain.totalEntries >= 3);
    assert.equal(sumA.auditChain.brokenEntries, 0);
    assert.equal(sumA.evidence.users, 2);
    assert.equal(sumA.evidence.activeApiTokens, 1);
    assert.equal(sumA.evidence.revokedApiTokens, 1);
    assert.equal(sumA.evidence.scansCompleted, 1);
    assert.equal(sumA.evidence.dependenciesTracked, 1);
    assert.ok(sumA.evidence.openFindings >= 1);

    const controlIds = sumA.controls.map((c: { controlId: string }) => c.controlId);
    for (const id of ['CC6.1', 'CC6.2', 'CC6.3', 'CC7.2', 'CC8.1', 'A.5.15', 'A.8.9', 'A.8.25', 'A.8.28', 'A.8.32']) {
      assert.ok(controlIds.includes(id), `controls includes ${id}`);
    }

    // 4. Tenant B sees zero scans/tokens/dependencies from Tenant A
    const resB = await app.inject({ method: 'GET', url: '/audit/compliance-summary', headers: { authorization: `Bearer ${tokenB}` } });
    assert.equal(resB.statusCode, 200, resB.body);
    const sumB = JSON.parse(resB.body);
    assert.equal(sumB.evidence.scansCompleted, 0);
    assert.equal(sumB.evidence.dependenciesTracked, 0);
    assert.equal(sumB.evidence.activeApiTokens, 0);
    assert.equal(sumB.evidence.users, 1);
  });
});
