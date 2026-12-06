/**
 * T-P7-RUN-02 findings-only refuse; T-P7-RUN-04 revoked runner bearer 401.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { buildApp } from '../src/app';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant } from '../src/db/pg';
import {
  assertFindingsOnlyPayload,
  buildPollEnvelope,
  generateRunnerBearer,
  mintRunnerPollToken,
} from '../src/services/enterprise/runnerPoll';

describe('T-P7-RUN-02 and T-P7-RUN-04', { concurrency: false }, () => {
  let app: Awaited<ReturnType<typeof buildApp>>;
  let tenant: TestTenant;

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('run24');
    app = await buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    await app.close();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P7-RUN-02 pure findings-only helper', () => {
    assert.equal(assertFindingsOnlyPayload({ findings: [] }).ok, true);
    assert.equal(assertFindingsOnlyPayload({ command: 'rm -rf' }).ok, false);
    assert.equal(assertFindingsOnlyPayload({ findings: [], exec: true }).ok, false);
  });

  test('T-P7-RUN-05 poll envelope is stub_empty + findings-only honesty', () => {
    const env = buildPollEnvelope();
    assert.equal(env.queueStatus, 'stub_empty');
    assert.equal(env.jobs.length, 0);
    assert.equal(env.upload.kind, 'findings-only');
    assert.equal(env.honesty.findingsOnly, true);
    assert.equal(env.honesty.executionRefused, true);
    assert.match(env.honesty.note, /stub/i);
  });

  test('T-P7-RUN-02 upload refuses execution keys; T-P7-RUN-04 revoked token 401', async () => {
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
      payload: { name: 'edge-2', publicKey: 'pk-2' },
    });
    assert.equal(registered.statusCode, 200, registered.body);
    const body = registered.json() as { pollToken: string; id: string };
    const raw = generateRunnerBearer();
    const minted = await withTenant(tenant.tenantId, tenant.userId, () =>
      mintRunnerPollToken({
        tenantId: tenant.tenantId,
        runnerId: body.id,
        rawToken: raw,
      }),
    );

    const execRefuse = await app.inject({
      method: 'POST',
      url: '/runners/v1/findings',
      headers: { authorization: `Bearer ${body.pollToken}` },
      payload: { findings: [], command: 'id' },
    });
    assert.equal(execRefuse.statusCode, 400, execRefuse.body);
    assert.equal((execRefuse.json() as { code?: string }).code, 'execution_refused');

    const revoked = await app.inject({
      method: 'POST',
      url: `/platform/enterprise/runner-tokens/${minted.id}/revoke`,
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(revoked.statusCode, 200, revoked.body);

    const dead = await app.inject({
      method: 'GET',
      url: '/runners/v1/jobs',
      headers: { authorization: `Bearer ${raw}` },
    });
    assert.equal(dead.statusCode, 401, dead.body);
  });
});
