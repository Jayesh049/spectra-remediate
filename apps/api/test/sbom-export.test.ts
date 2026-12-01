import assert from 'node:assert/strict';
import crypto from 'node:crypto';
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

async function signIn(t: TestTenant): Promise<string> {
  const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
  assert.equal(res.statusCode, 200, res.body);
  return JSON.parse(res.body).token as string;
}

const LOCK = JSON.stringify({
  name: 'sbom-demo',
  lockfileVersion: 3,
  packages: {
    '': { name: 'sbom-demo', version: '1.0.0' },
    'node_modules/lodash': { version: '4.17.20', license: 'MIT' },
    'node_modules/express': { version: '4.18.2', license: 'MIT' },
  },
});

before(async () => {
  await prepareDatabase();
  const { buildApp } = await import('../src/app');
  app = await buildApp({ logger: false });
  tenantA = await createTenant('sbom-a');
  tenantB = await createTenant('sbom-b');
  tokenA = await signIn(tenantA);
  tokenB = await signIn(tenantB);
});

after(async () => {
  await app?.close();
  if (tenantA) await dropTenant(tenantA.tenantId);
  if (tenantB) await dropTenant(tenantB.tenantId);
  await closeDatabase();
});

describe('CycloneDX 1.5 SBOM export routes', () => {
  test('exports valid CycloneDX 1.5 JSON with linked vulnerabilities and enforces tenant isolation', async () => {
    const zip = new AdmZip();
    zip.addFile('package.json', Buffer.from(JSON.stringify({ name: 'sbom-demo', version: '1.0.0', dependencies: { lodash: '4.17.20', express: '4.18.2' } }), 'utf8'));
    zip.addFile('package-lock.json', Buffer.from(LOCK, 'utf8'));
    zip.addFile('index.js', Buffer.from('console.log("ok");\n', 'utf8'));
    const { payload, headers } = multipart([{ name: 'file', filename: 'sbom-demo.zip', data: zip.toBuffer() }]);
    const up = await app.inject({ method: 'POST', url: '/projects/upload', headers: { ...headers, authorization: `Bearer ${tokenA}` }, payload });
    assert.equal(up.statusCode, 200, up.body);
    const projectId = JSON.parse(up.body).project.id as string;

    // Project with no scans yet returns 404
    const noScanYet = await app.inject({ method: 'GET', url: `/security/projects/${projectId}/sbom`, headers: { authorization: `Bearer ${tokenA}` } });
    assert.equal(noScanYet.statusCode, 404);

    // Run scan -> stores dependencies and dependency findings
    const scanRes = await app.inject({
      method: 'POST',
      url: `/security/projects/${projectId}/scan`,
      headers: { authorization: `Bearer ${tokenA}` },
      payload: { commitSha: crypto.randomBytes(20).toString('hex') },
    });
    assert.equal(scanRes.statusCode, 201, scanRes.body);
    const scanId = JSON.parse(scanRes.body).scan.id as string;

    // 1. Scan-scoped SBOM download
    const byScan = await app.inject({ method: 'GET', url: `/security/scans/${scanId}/sbom`, headers: { authorization: `Bearer ${tokenA}` } });
    assert.equal(byScan.statusCode, 200, byScan.body);
    assert.match(String(byScan.headers['content-type']), /^application\/vnd\.cyclonedx\+json/);
    assert.match(String(byScan.headers['content-disposition']), /^attachment; filename=".*-sbom\.cdx\.json"$/);

    const bom = JSON.parse(byScan.body) as {
      bomFormat: string;
      specVersion: string;
      metadata: { tools?: { components?: Array<{ name: string }> } };
      components: Array<{ 'bom-ref': string; purl: string; name: string; version: string }>;
      vulnerabilities: Array<{ id: string; cwes?: number[]; ratings?: Array<{ severity?: string }>; affects?: Array<{ ref: string }>; analysis?: { state?: string } }>;
    };
    assert.equal(bom.bomFormat, 'CycloneDX');
    assert.equal(bom.specVersion, '1.5');
    assert.equal(bom.metadata.tools?.components?.[0]?.name, 'spectra-scanner');
    assert.equal(bom.components.length, 2);

    const refs = new Set(bom.components.map((c) => c['bom-ref']));
    assert.equal(refs.size, bom.components.length, 'every component bom-ref is unique');

    const lodashComp = bom.components.find((c) => c.name === 'lodash')!;
    assert.ok(lodashComp);
    const lodashVuln = bom.vulnerabilities.find((v) => v.id === 'GHSA-35jh-r3h4-6jhm');
    assert.ok(lodashVuln, 'lodash advisory linked in SBOM vulnerabilities');
    assert.deepEqual(lodashVuln!.cwes, [1395]);
    assert.equal(lodashVuln!.ratings?.[0]?.severity, 'high');
    assert.ok(lodashVuln!.affects?.some((a) => a.ref === lodashComp['bom-ref'] && refs.has(a.ref)), 'affects[*].ref resolves to component bom-ref');

    // 2. Project-scoped SBOM download returns latest completed scan
    const byProject = await app.inject({ method: 'GET', url: `/security/projects/${projectId}/sbom`, headers: { authorization: `Bearer ${tokenA}` } });
    assert.equal(byProject.statusCode, 200, byProject.body);
    assert.match(String(byProject.headers['content-type']), /^application\/vnd\.cyclonedx\+json/);
    const projectBom = JSON.parse(byProject.body);
    assert.equal(projectBom.components.length, 2);
    assert.equal(projectBom.vulnerabilities.length, bom.vulnerabilities.length);

    // 3. Finding triage decision surfaces in VEX analysis field on next SBOM export
    const findingsRes = await app.inject({ method: 'GET', url: `/security/findings?projectId=${projectId}&kind=dependency`, headers: { authorization: `Bearer ${tokenA}` } });
    const depFindingId = JSON.parse(findingsRes.body).findings[0]?.id as string;
    assert.ok(depFindingId);
    const patch = await app.inject({
      method: 'PATCH',
      url: `/security/findings/${depFindingId}/status`,
      headers: { authorization: `Bearer ${tokenA}` },
      payload: { status: 'false_positive', reason: 'Not reachable in this service' },
    });
    assert.equal(patch.statusCode, 200, patch.body);
    const vexRes = await app.inject({ method: 'GET', url: `/security/scans/${scanId}/sbom`, headers: { authorization: `Bearer ${tokenA}` } });
    const vexBom = JSON.parse(vexRes.body);
    assert.equal(vexBom.vulnerabilities.find((v: { id: string }) => v.id === 'GHSA-35jh-r3h4-6jhm')?.analysis?.state, 'false_positive');

    // 4. Cross-tenant & missing scan isolation
    assert.equal((await app.inject({ method: 'GET', url: `/security/scans/${scanId}/sbom`, headers: { authorization: `Bearer ${tokenB}` } })).statusCode, 404);
    assert.equal((await app.inject({ method: 'GET', url: `/security/projects/${projectId}/sbom`, headers: { authorization: `Bearer ${tokenB}` } })).statusCode, 404);
    assert.equal((await app.inject({ method: 'GET', url: '/security/scans/no-such-scan/sbom', headers: { authorization: `Bearer ${tokenA}` } })).statusCode, 404);
  });
});
