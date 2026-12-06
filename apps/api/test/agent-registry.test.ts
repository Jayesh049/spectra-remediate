/**
 * B9 — ToolRegistry + zero unapproved ACT + resume via SEAL.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import {
  listTools,
  recordToolCall,
  resumeAfterApproval,
  startAgentRun,
} from '../src/services/agent/store';
import { decideApproval, getApproval } from '../src/services/seal/approvals';
import { FakeWaf } from '../src/services/seal/adapters/fakeWaf';
import { FakeGithub } from '../src/services/seal/adapters/fakeGithub';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant } from '../src/db/pg';

describe('Agent ToolRegistry (B9)', () => {
  let tenant: TestTenant;
  let approver = '';

  before(async () => {
    process.env.JWT_SECRET = process.env.JWT_SECRET || 'agent-reg-secret';
    process.env.SEAL_HMAC_SECRET = process.env.SEAL_HMAC_SECRET || 'agent-reg-hmac';
    process.env.ALG_SEAL_ENABLED = 'true';
    await prepareDatabase();
    tenant = await createTenant('agreg');
    approver = `appr-${tenant.userId.slice(0, 8)}`;
    FakeWaf.reset();
    FakeGithub.reset();
  });

  after(async () => {
    FakeWaf.reset();
    FakeGithub.reset();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P5-REG-01 catalog has READ/PROPOSE/ACT only declared tools', () => {
    const tools = listTools();
    assert.ok(tools.some((t) => t.name === 'list_findings' && t.tier === 'READ'));
    assert.ok(tools.some((t) => t.name === 'request_playbook' && t.tier === 'PROPOSE'));
    assert.ok(tools.some((t) => t.name === 'block_ip' && t.tier === 'ACT'));
    assert.ok(tools.some((t) => t.name === 'open_github_pr' && t.tier === 'ACT'));
    assert.equal(tools.every((t) => ['READ', 'PROPOSE', 'ACT'].includes(t.tier)), true);
  });

  test('T-P5-REG-02 unknown tool refused', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const run = await startAgentRun({ tenantId: tenant.tenantId, createdBy: tenant.userId });
      await assert.rejects(
        () =>
          recordToolCall({
            tenantId: tenant.tenantId,
            runId: run.id,
            createdBy: tenant.userId,
            toolName: 'rm_rf_root',
            args: {},
          }),
        /Unknown tool/,
      );
    });
  });

  test('T-P5-ACT-01 ACT without approval does not call FakeWaf/FakeGithub', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      FakeWaf.reset();
      FakeGithub.reset();
      const run = await startAgentRun({ tenantId: tenant.tenantId, createdBy: tenant.userId });
      const beforeWaf = FakeWaf.stats().applyCount;
      const beforeGh = FakeGithub.stats().applyCount;
      const parked = await recordToolCall({
        tenantId: tenant.tenantId,
        runId: run.id,
        createdBy: tenant.userId,
        toolName: 'block_ip',
        args: { ip: '203.0.113.50', evidence: '203.0.113.50 alert' },
      });
      assert.ok(parked.approvalId);
      assert.equal(parked.resultStatus, 'awaiting_approval');
      assert.equal(FakeWaf.stats().applyCount, beforeWaf);
      assert.equal(FakeGithub.stats().applyCount, beforeGh);
    });
  });

  test('T-P5-ACT-02 resume after second-party approve applies via SEAL once', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      FakeWaf.reset();
      const run = await startAgentRun({ tenantId: tenant.tenantId, createdBy: tenant.userId });
      const parked = await recordToolCall({
        tenantId: tenant.tenantId,
        runId: run.id,
        createdBy: tenant.userId,
        toolName: 'block_ip',
        args: { ip: '198.51.100.9', evidence: '198.51.100.9 sighting' },
      });
      assert.ok(parked.approvalId);
      assert.equal(FakeWaf.stats().applyCount, 0);

      const decided = await decideApproval({
        tenantId: tenant.tenantId,
        id: parked.approvalId!,
        decision: 'approved',
        decidedBy: approver,
      });
      assert.equal(decided.status, 'approved');
      const approval = await getApproval(tenant.tenantId, parked.approvalId!);
      assert.ok(approval?.tokenHmac);

      const resumed = await resumeAfterApproval({
        tenantId: tenant.tenantId,
        runId: run.id,
        approvalId: parked.approvalId!,
        tokenHmac: approval!.tokenHmac,
        resumedBy: approver,
      });
      assert.equal(resumed.sealed.state, 'completed');
      assert.equal(FakeWaf.stats().applyCount, 1);
    });
  });

  test('T-P5-ACT-03 open_github_pr goes through FakeGithub only after resume', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      FakeGithub.reset();
      const run = await startAgentRun({ tenantId: tenant.tenantId, createdBy: tenant.userId });
      const parked = await recordToolCall({
        tenantId: tenant.tenantId,
        runId: run.id,
        createdBy: tenant.userId,
        toolName: 'open_github_pr',
        args: {
          repo: 'acme/spectra',
          branch: 'aise/fix/demo1',
          title: 'fix xss',
          evidence: 'acme/spectra finding',
        },
      });
      assert.equal(FakeGithub.stats().applyCount, 0);
      await decideApproval({
        tenantId: tenant.tenantId,
        id: parked.approvalId!,
        decision: 'approved',
        decidedBy: approver,
      });
      const approval = await getApproval(tenant.tenantId, parked.approvalId!);
      await resumeAfterApproval({
        tenantId: tenant.tenantId,
        runId: run.id,
        approvalId: parked.approvalId!,
        tokenHmac: approval!.tokenHmac,
        resumedBy: approver,
      });
      assert.equal(FakeGithub.stats().applyCount, 1);
    });
  });

  test('T-P5-READ-01 scan_diff refuses over 200KB', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const run = await startAgentRun({ tenantId: tenant.tenantId, createdBy: tenant.userId });
      const huge = 'x'.repeat(200 * 1024 + 1);
      await assert.rejects(
        () =>
          recordToolCall({
            tenantId: tenant.tenantId,
            runId: run.id,
            createdBy: tenant.userId,
            toolName: 'scan_diff',
            args: { diff: huge },
          }),
        (err: unknown) =>
          err instanceof Error &&
          (err as { code?: string }).code === 'mcp_size' &&
          err.message.includes('204800'),
      );
    });
  });
});
