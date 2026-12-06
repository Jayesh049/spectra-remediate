/**
 * T-P5-LLM — heuristic/LLM planner over ToolRegistry (ACT never auto-planned).
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import {
  planInvestigationHeuristic,
  sanitizePlan,
} from '../src/services/agent/planner';
import {
  listToolCalls,
  runPlannedInvestigate,
  startAgentRun,
} from '../src/services/agent/store';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant } from '../src/db/pg';

describe('T-P5-LLM planned investigate', () => {
  let tenant: TestTenant;

  before(async () => {
    process.env.JWT_SECRET = process.env.JWT_SECRET || 'agent-plan-secret';
    process.env.SEAL_HMAC_SECRET = process.env.SEAL_HMAC_SECRET || 'agent-plan-hmac';
    process.env.ALG_SEAL_ENABLED = 'true';
    delete process.env.SPECTRA_AGENT_LLM;
    await prepareDatabase();
    tenant = await createTenant('agplan');
  });

  after(async () => {
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P5-LLM-01 heuristic plan has no ACT and ends with finish', () => {
    const steps = planInvestigationHeuristic({
      tenantId: 't',
      runId: 'r',
      incidentId: 'inc-1',
    });
    assert.ok(steps.length >= 3);
    assert.equal(steps[steps.length - 1]?.toolName, 'finish_investigation');
    assert.ok(steps.every((s) => s.toolName !== 'block_ip' && s.toolName !== 'open_github_pr'));
    assert.ok(steps.some((s) => s.toolName === 'get_incident'));
  });

  test('T-P5-LLM-02 sanitizePlan drops ACT tools', () => {
    const steps = sanitizePlan([
      { toolName: 'list_findings', args: { limit: 1 } },
      { toolName: 'block_ip', args: { ip: '1.2.3.4', evidence: '1.2.3.4 bad' } },
      { toolName: 'propose_fix', args: { summary: 'x' } },
    ]);
    assert.ok(steps.every((s) => s.toolName !== 'block_ip'));
    assert.equal(steps[steps.length - 1]?.toolName, 'finish_investigation');
  });

  test('T-P5-LLM-03 runPlannedInvestigate heuristic completes without ACT', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const started = await startAgentRun({
        tenantId: tenant.tenantId,
        createdBy: tenant.userId,
      });
      const result = await runPlannedInvestigate({
        tenantId: tenant.tenantId,
        runId: started.id,
        createdBy: tenant.userId,
        mode: 'heuristic',
      });
      assert.equal(result.planner?.source, 'heuristic');
      assert.ok(result.outcomes.every((o) => o.ok));
      assert.equal(result.run?.state, 'completed');
      const calls = await listToolCalls(tenant.tenantId, started.id);
      assert.ok(calls.every((c) => c.tier !== 'ACT'));
      assert.ok(calls.some((c) => c.tool_name === 'finish_investigation'));
    });
  });

  test('T-P5-LLM-04 mode=llm without SPECTRA_AGENT_LLM falls back to heuristic', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      delete process.env.SPECTRA_AGENT_LLM;
      const started = await startAgentRun({
        tenantId: tenant.tenantId,
        createdBy: tenant.userId,
      });
      const result = await runPlannedInvestigate({
        tenantId: tenant.tenantId,
        runId: started.id,
        createdBy: tenant.userId,
        mode: 'llm',
      });
      assert.equal(result.planner?.source, 'heuristic');
      assert.equal(result.run?.state, 'completed');
    });
  });
});
