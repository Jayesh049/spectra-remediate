/**
 * Phase 5 edge cases: provenance, truncation, expired/double agent resume, concurrent decide.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import {
  recordToolCall,
  resumeAfterApproval,
  startAgentRun,
} from '../src/services/agent/store';
import { TOOL_RESULT_TRUNCATE_CHARS } from '../src/services/agent/registry';
import { decideApproval, getApproval } from '../src/services/seal/approvals';
import { FakeWaf } from '../src/services/seal/adapters/fakeWaf';
import { exec } from '../src/db/client';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant } from '../src/db/pg';

describe('Agent edges (Phase 5)', () => {
  let tenant: TestTenant;
  let approver = '';

  before(async () => {
    process.env.JWT_SECRET = process.env.JWT_SECRET || 'agent-edge-secret';
    process.env.SEAL_HMAC_SECRET = process.env.SEAL_HMAC_SECRET || 'agent-edge-hmac';
    process.env.ALG_SEAL_ENABLED = 'true';
    await prepareDatabase();
    tenant = await createTenant('agedge');
    approver = `appr-${tenant.userId.slice(0, 8)}`;
    FakeWaf.reset();
  });

  after(async () => {
    FakeWaf.reset();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P5-PROV-01 ACT without provenance overlap refused', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const run = await startAgentRun({ tenantId: tenant.tenantId, createdBy: tenant.userId });
      await assert.rejects(
        () =>
          recordToolCall({
            tenantId: tenant.tenantId,
            runId: run.id,
            createdBy: tenant.userId,
            toolName: 'block_ip',
            args: { ip: '203.0.113.80', evidence: 'zzzz' },
            provenanceText: 'no-overlap-here',
          }),
        (err: Error & { code?: string }) => {
          assert.equal(err.code, 'provenance');
          return true;
        },
      );
      assert.equal(FakeWaf.stats().applyCount, 0);
    });
  });

  test('T-P5-TRUNC-01 huge tool result is truncated with truncation stated', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const run = await startAgentRun({ tenantId: tenant.tenantId, createdBy: tenant.userId });
      const summary = 'S'.repeat(TOOL_RESULT_TRUNCATE_CHARS + 500);
      const call = await recordToolCall({
        tenantId: tenant.tenantId,
        runId: run.id,
        createdBy: tenant.userId,
        toolName: 'propose_fix',
        args: { summary },
      });
      assert.equal(call.resultStatus, 'truncated');
      const result = call.result as { truncated?: boolean; maxChars?: number; preview?: string };
      assert.equal(result.truncated, true);
      assert.equal(result.maxChars, TOOL_RESULT_TRUNCATE_CHARS);
      assert.ok(typeof result.preview === 'string');
      assert.ok((result.preview as string).length <= TOOL_RESULT_TRUNCATE_CHARS);
    });
  });

  test('T-P5-ACT-EXP-01 expired approval resume keeps FakeWaf at 0', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      FakeWaf.reset();
      const run = await startAgentRun({ tenantId: tenant.tenantId, createdBy: tenant.userId });
      const parked = await recordToolCall({
        tenantId: tenant.tenantId,
        runId: run.id,
        createdBy: tenant.userId,
        toolName: 'block_ip',
        args: { ip: '203.0.113.81', evidence: '203.0.113.81 expired-path' },
      });
      assert.ok(parked.approvalId);
      const past = new Date(Date.now() - 60_000).toISOString();
      await exec(
        `UPDATE approval_requests
            SET expires_at = $3,
                provenance = jsonb_set(provenance, '{expiresAt}', to_jsonb($3::text), true)
          WHERE tenant_id = $1 AND id = $2`,
        [tenant.tenantId, parked.approvalId, past],
      );
      await assert.rejects(
        () =>
          decideApproval({
            tenantId: tenant.tenantId,
            id: parked.approvalId!,
            decision: 'approved',
            decidedBy: approver,
          }),
        (err: Error & { code?: string }) => {
          assert.equal(err.code, 'expired');
          return true;
        },
      );
      assert.equal(FakeWaf.stats().applyCount, 0);
    });
  });

  test('T-P5-ACT-DBL-01 second resume after consume refuses; FakeWaf stays 1', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      FakeWaf.reset();
      const run = await startAgentRun({ tenantId: tenant.tenantId, createdBy: tenant.userId });
      const parked = await recordToolCall({
        tenantId: tenant.tenantId,
        runId: run.id,
        createdBy: tenant.userId,
        toolName: 'block_ip',
        args: { ip: '203.0.113.82', evidence: '203.0.113.82 double-resume' },
      });
      await decideApproval({
        tenantId: tenant.tenantId,
        id: parked.approvalId!,
        decision: 'approved',
        decidedBy: approver,
      });
      const approval = await getApproval(tenant.tenantId, parked.approvalId!);
      assert.ok(approval?.tokenHmac);
      await resumeAfterApproval({
        tenantId: tenant.tenantId,
        runId: run.id,
        approvalId: parked.approvalId!,
        tokenHmac: approval!.tokenHmac,
        resumedBy: approver,
      });
      assert.equal(FakeWaf.stats().applyCount, 1);
      await assert.rejects(
        () =>
          resumeAfterApproval({
            tenantId: tenant.tenantId,
            runId: run.id,
            approvalId: parked.approvalId!,
            tokenHmac: approval!.tokenHmac,
            resumedBy: approver,
          }),
        () => true,
      );
      assert.equal(FakeWaf.stats().applyCount, 1);
    });
  });

  test('T-P5-QUERY-01 query_events allowlists filters and refuses SQL', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const run = await startAgentRun({ tenantId: tenant.tenantId, createdBy: tenant.userId });
      const ok = await recordToolCall({
        tenantId: tenant.tenantId,
        runId: run.id,
        createdBy: tenant.userId,
        toolName: 'query_events',
        args: { query: 'severity:high', limit: 5 },
      });
      assert.equal(ok.resultStatus, 'ok');
      const payload = ok.result as { compiled?: boolean; filters?: { severity?: string }; rows?: unknown[] };
      assert.equal(payload.compiled, true);
      assert.equal(payload.filters?.severity, 'high');
      assert.ok(Array.isArray(payload.rows));

      await assert.rejects(
        () =>
          recordToolCall({
            tenantId: tenant.tenantId,
            runId: run.id,
            createdBy: tenant.userId,
            toolName: 'query_events',
            args: { query: 'DROP TABLE findings' },
          }),
        (err: Error & { code?: string }) => {
          assert.equal(err.code, 'query_refuse');
          return true;
        },
      );
    });
  });
});
