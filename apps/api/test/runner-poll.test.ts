/**
 * Phase 7 B11: hybrid runner poll contract stub + optional cosign refuse.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { buildApp } from '../src/app';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { contentDigest, signImageDigest } from '../src/services/enterprise/cosignFixture';

describe('T-P7-RUN hybrid runner poll', { concurrency: false }, () => {
  let app: Awaited<ReturnType<typeof buildApp>>;
  let tenant: TestTenant;

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('runner');
    app = await buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    await app.close();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P7-RUN-03 runner bearer polls jobs envelope and accepts findings stub', async () => {
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    const token = (login.json() as { token: string }).token;

    const registered = await app.inject({
      method: 'POST',
      url: '/platform/enterprise/runners',
      headers: { authorization: `Bearer ${token}` },
      payload: { name: 'edge-1', publicKey: 'pk-test' },
    });
    assert.equal(registered.statusCode, 200, registered.body);
    const body = registered.json() as { pollToken: string; poll: { contractVersion: string } };
    assert.equal(body.poll.contractVersion, 'spectra-hybrid-v1');
    assert.ok(body.pollToken.startsWith('run_'));

    const jobs = await app.inject({
      method: 'GET',
      url: '/runners/v1/jobs',
      headers: { authorization: `Bearer ${body.pollToken}` },
    });
    assert.equal(jobs.statusCode, 200, jobs.body);
    const envelope = jobs.json() as { contractVersion: string; jobs: unknown[]; upload: { path: string } };
    assert.equal(envelope.contractVersion, 'spectra-hybrid-v1');
    assert.equal(envelope.jobs.length, 0);
    assert.equal(envelope.upload.path, '/runners/v1/findings');

    const upload = await app.inject({
      method: 'POST',
      url: '/runners/v1/findings',
      headers: { authorization: `Bearer ${body.pollToken}` },
      payload: { findings: [{ id: 'f-1', title: 'stub' }] },
    });
    assert.equal(upload.statusCode, 200, upload.body);
    assert.equal((upload.json() as { stub: boolean }).stub, true);

    const digest = contentDigest('runner-image');
    const unsigned = await app.inject({
      method: 'POST',
      url: '/runners/v1/findings',
      headers: { authorization: `Bearer ${body.pollToken}` },
      payload: { findings: [], imageDigest: digest },
    });
    assert.equal(unsigned.statusCode, 400, unsigned.body);
    assert.equal((unsigned.json() as { code?: string }).code, 'unsigned');

    const signed = await app.inject({
      method: 'POST',
      url: '/runners/v1/findings',
      headers: { authorization: `Bearer ${body.pollToken}` },
      payload: { findings: [], imageDigest: digest, imageSignature: signImageDigest(digest) },
    });
    assert.equal(signed.statusCode, 200, signed.body);
  });
});
