/**
 * Agent run store (Phase 5). ACT tools require SEAL approval + resume via gate.
 */
import { randomUUID } from 'node:crypto';
import { exec, q, q1 } from '../../db/client';
import {
  AGENT_DEFAULTS,
  detectLoopRepeat,
  toolCostUsd,
  toolFingerprint,
  withinBudget,
  type ToolTier,
} from './loop';
import {
  assertKnownTool,
  listTools,
  provenanceOverlaps,
  truncateToolResult,
  type AgentToolName,
} from './registry';
import { createApproval, getApproval, hashArgs } from '../seal/approvals';
import { executeSealedPlaybook } from '../seal/gate';
import { FakeWaf } from '../seal/adapters/fakeWaf';
import { FakeGithub } from '../seal/adapters/fakeGithub';

const SCAN_DIFF_MAX_BYTES = 200 * 1024;

/**
 * Bounded allowlisted query compiler (WP-5.2 READ). Accepts key:value tokens only —
 * never interpolates raw SQL. Filters findings by severity / type / status.
 */
async function compileQueryEvents(tenantId: string, args: Record<string, unknown>) {
  const qtext = String(args.query ?? '').slice(0, 200);
  if (/\b(drop|delete|insert|update|alter|union|;|--|\/\*)\b/i.test(qtext)) {
    throw Object.assign(new Error('query_events refuses SQL keywords'), {
      status: 400,
      code: 'query_refuse',
    });
  }
  const limit = Math.min(Math.max(1, Number(args.limit ?? 25) || 25), 50);
  const tokens = qtext
    .split(/\s+/)
    .map((t) => t.trim())
    .filter(Boolean);
  let severity: string | null = null;
  let type: string | null = null;
  let status: string | null = null;
  for (const tok of tokens) {
    const m = /^([a-z_]+):([a-z0-9_.*-]+)$/i.exec(tok);
    if (!m) continue;
    const key = m[1]!.toLowerCase();
    const val = m[2]!;
    if (key === 'severity') severity = val.toLowerCase();
    else if (key === 'type' || key === 'cwe') type = val.toLowerCase();
    else if (key === 'status') status = val.toLowerCase();
  }
  const rows = await q(
    `SELECT id, severity, type, status, file, created_at
       FROM findings
      WHERE tenant_id = $1
        AND ($2::text IS NULL OR lower(severity) = $2)
        AND ($3::text IS NULL OR lower(type) LIKE '%' || $3 || '%')
        AND ($4::text IS NULL OR lower(status) = $4)
      ORDER BY created_at DESC
      LIMIT $5`,
    [tenantId, severity, type, status, limit],
  );
  return {
    compiled: true,
    query: qtext,
    filters: { severity, type, status, limit },
    rows,
    note: 'safe allowlisted compiler (findings; no raw SQL)',
  };
}

export async function startAgentRun(input: {
  tenantId: string;
  createdBy: string;
  incidentId?: string | null;
  maxSteps?: number;
  maxCostUsd?: number;
}) {
  const id = randomUUID();
  const now = new Date().toISOString();
  const maxSteps = Math.max(1, Math.floor(input.maxSteps ?? AGENT_DEFAULTS.maxSteps));
  const maxCostUsd = Math.max(0.01, Number(input.maxCostUsd ?? AGENT_DEFAULTS.maxCostUsd));
  await exec(
    `INSERT INTO agent_runs
       (id, tenant_id, incident_id, state, status, step_count, cost_usd, max_steps, max_cost_usd, created_by, created_at, updated_at)
     VALUES ($1,$2,$3,'running','running',0,0,$4,$5,$6,$7,$7)`,
    [id, input.tenantId, input.incidentId ?? null, maxSteps, maxCostUsd, input.createdBy, now],
  );
  return {
    id,
    state: 'running',
    limits: { maxSteps, maxCostUsd, maxRepeats: AGENT_DEFAULTS.maxRepeats },
    tools: listTools(),
    createdAt: now,
  };
}

/** Resume a budget-paused run by extending limits (WP-5.3 resumable stop). */
export async function resumePausedRun(input: {
  tenantId: string;
  runId: string;
  extendSteps?: number;
  extendCostUsd?: number;
}) {
  const run = await getAgentRun(input.tenantId, input.runId);
  if (!run) throw Object.assign(new Error('Agent run not found'), { status: 404 });
  if (run.state !== 'paused') {
    throw Object.assign(new Error(`Run is ${run.state}, expected paused`), { status: 409, code: 'not_paused' });
  }
  const addSteps = Math.max(1, Math.floor(input.extendSteps ?? AGENT_DEFAULTS.maxSteps));
  const addCost = Math.max(0.01, Number(input.extendCostUsd ?? AGENT_DEFAULTS.maxCostUsd));
  const now = new Date().toISOString();
  await exec(
    `UPDATE agent_runs
        SET state = 'running',
            max_steps = max_steps + $3,
            max_cost_usd = max_cost_usd + $4,
            updated_at = $5
      WHERE tenant_id = $1 AND id = $2`,
    [input.tenantId, input.runId, addSteps, addCost, now],
  );
  return getAgentRun(input.tenantId, input.runId);
}

export async function getAgentRun(tenantId: string, id: string) {
  return q1(`SELECT * FROM agent_runs WHERE tenant_id = $1 AND id = $2`, [tenantId, id]);
}

export async function listAgentRuns(tenantId: string) {
  return q(
    `SELECT * FROM agent_runs WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 50`,
    [tenantId],
  );
}

export async function listToolCalls(tenantId: string, runId: string) {
  return q(
    `SELECT * FROM tool_calls WHERE tenant_id = $1 AND run_id = $2 ORDER BY created_at ASC`,
    [tenantId, runId],
  );
}

function redactSecrets(value: unknown): unknown {
  const raw = JSON.stringify(value ?? null);
  const scrubbed = raw
    .replace(/sk-[A-Za-z0-9]{16,}/g, '[REDACTED]')
    .replace(/(api[_-]?key|secret|token|password)\s*[:=]\s*["']?[^"',}\s]+/gi, '$1=[REDACTED]');
  try {
    return JSON.parse(scrubbed);
  } catch {
    return { redacted: true, preview: scrubbed.slice(0, 500) };
  }
}

async function executeReadOrPropose(
  toolName: AgentToolName,
  args: Record<string, unknown>,
  ctx: { tenantId: string; runId: string; incidentId: string | null },
): Promise<unknown> {
  switch (toolName) {
    case 'list_findings': {
      const limit = Math.min(Number(args.limit ?? 25), 100);
      return q(
        `SELECT id, severity, type, status, file, created_at
           FROM findings WHERE tenant_id = $1
           ORDER BY created_at DESC LIMIT $2`,
        [ctx.tenantId, limit],
      );
    }
    case 'list_incident_alerts': {
      if (!ctx.incidentId) return { alerts: [], note: 'no incident on run' };
      return q(
        `SELECT id, severity, title, status, created_at
           FROM runtime_alerts WHERE tenant_id = $1 AND incident_id = $2
           ORDER BY created_at DESC LIMIT 50`,
        [ctx.tenantId, ctx.incidentId],
      ).catch(() => ({ alerts: [], note: 'runtime_alerts unavailable' }));
    }
    case 'get_incident': {
      const id = String(args.incidentId ?? ctx.incidentId ?? '');
      if (!id) return { error: 'incidentId required' };
      return q1(`SELECT * FROM incidents WHERE tenant_id = $1 AND id = $2`, [ctx.tenantId, id]);
    }
    case 'query_events': {
      return compileQueryEvents(ctx.tenantId, args);
    }
    case 'scan_diff': {
      const diff = String(args.diff ?? args.diff_text ?? '');
      const bytes = Buffer.byteLength(diff, 'utf8');
      if (bytes > SCAN_DIFF_MAX_BYTES) {
        throw Object.assign(new Error(`scan_diff exceeds ${SCAN_DIFF_MAX_BYTES} bytes`), {
          status: 413,
          code: 'mcp_size',
        });
      }
      const findings: string[] = [];
      if (/eval\s*\(|innerHTML\s*=|password\s*=/i.test(diff)) findings.push('suspicious_pattern');
      return { bytes, findings, ok: findings.length === 0 };
    }
    case 'check_package': {
      const name = String(args.name ?? args.package ?? '');
      const version = String(args.version ?? 'latest');
      return redactSecrets({
        name,
        version,
        risk: /evil|malware|typosquat/i.test(name) ? 'high' : 'low',
        advisoryCount: /evil|malware/i.test(name) ? 1 : 0,
      });
    }
    case 'propose_fix': {
      return {
        proposalId: randomUUID(),
        summary: String(args.summary ?? 'draft fix'),
        status: 'draft',
      };
    }
    case 'request_playbook': {
      return {
        playbookRequestId: randomUUID(),
        mode: 'dry_run',
        note: 'Phase 6 dry-run id only; live apply needs separate SEAL approval',
        action: String(args.action ?? 'block_ip'),
        target: String(args.target ?? args.ip ?? ''),
      };
    }
    case 'finish_investigation': {
      await exec(
        `UPDATE agent_runs SET state = 'completed', updated_at = $3 WHERE tenant_id = $1 AND id = $2`,
        [ctx.tenantId, ctx.runId, new Date().toISOString()],
      );
      return { concluded: true, narrative: String(args.narrative ?? args.summary ?? '') };
    }
    default:
      throw Object.assign(new Error(`Tool ${toolName} is not executable as READ/PROPOSE`), {
        status: 400,
        code: 'tool_tier',
      });
  }
}

function actStepForTool(toolName: AgentToolName, args: Record<string, unknown>) {
  if (toolName === 'open_github_pr') {
    return {
      adapter: 'fake_github',
      action: 'open_pr',
      target: String(args.repo ?? args.repoFullName ?? args.target ?? 'acme/app'),
      args,
    };
  }
  return {
    adapter: 'fake_waf',
    action: 'block_ip',
    target: String(args.ip ?? args.target ?? args.cidr ?? '0.0.0.0/0'),
    args,
  };
}

/** Ensure a playbook_execution exists so change_records FK is satisfied for agent ACT. */
async function ensureAgentSealExecution(tenantId: string, userId: string, runId: string): Promise<string> {
  const existing = await q1(
    `SELECT id FROM playbook_executions
      WHERE tenant_id = $1 AND created_by = $2 AND playbook_id IN (
        SELECT id FROM playbook_versions WHERE tenant_id = $1 AND name = $3
      )
      ORDER BY created_at DESC LIMIT 1`,
    [tenantId, userId, `agent-seal-${runId.slice(0, 8)}`],
  );
  if (existing?.id) return String(existing.id);

  const playbookId = randomUUID();
  const executionId = randomUUID();
  const now = new Date().toISOString();
  const name = `agent-seal-${runId.slice(0, 8)}`;
  await exec(
    `INSERT INTO playbook_versions (id, tenant_id, name, version, body, document, created_by, created_at)
     VALUES ($1,$2,$3,1,'{}'::jsonb,'{}'::jsonb,$4,$5)`,
    [playbookId, tenantId, name, userId, now],
  );
  await exec(
    `INSERT INTO playbook_executions
       (id, tenant_id, playbook_id, mode, state, status, approval_id, created_by, created_at, updated_at, started_at)
     VALUES ($1,$2,$3,'live','applying','applying',NULL,$4,$5,$5,$5)`,
    [executionId, tenantId, playbookId, userId, now],
  );
  return executionId;
}

export async function recordToolCall(input: {
  tenantId: string;
  runId: string;
  createdBy: string;
  tier?: ToolTier;
  toolName: string;
  args: unknown;
  /** Ignored — cost is always server tariff (WP-5.9). Kept for call-site compat. */
  costUsd?: number;
  provenanceText?: string;
}) {
  const tool = assertKnownTool(input.toolName);
  const tier = tool.tier;
  if (input.tier && input.tier.toUpperCase() !== tier) {
    throw Object.assign(new Error(`Tool ${tool.name} is tier ${tier}, not ${input.tier}`), {
      status: 400,
      code: 'tool_tier',
    });
  }

  const run = await getAgentRun(input.tenantId, input.runId);
  if (!run) throw Object.assign(new Error('Agent run not found'), { status: 404 });
  if (run.state !== 'running' && run.state !== 'awaiting_approval') {
    throw Object.assign(new Error(`Run is ${run.state}`), { status: 409 });
  }
  if (run.state === 'awaiting_approval' && tier !== 'ACT') {
    throw Object.assign(new Error('Run is awaiting approval; resume ACT or cancel'), {
      status: 409,
      code: 'awaiting_approval',
    });
  }

  const limits = {
    maxSteps: Number(run.max_steps ?? AGENT_DEFAULTS.maxSteps),
    maxCostUsd: Number(run.max_cost_usd ?? AGENT_DEFAULTS.maxCostUsd),
    maxRepeats: AGENT_DEFAULTS.maxRepeats,
  };
  const used = { steps: Number(run.step_count), costUsd: Number(run.cost_usd) };
  if (!withinBudget(used, limits)) {
    // Stop cleanly and resumably (phase-5 edge case) — not failed.
    await exec(
      `UPDATE agent_runs SET state = 'paused', status = 'budget', updated_at = $3 WHERE tenant_id = $1 AND id = $2`,
      [input.tenantId, input.runId, new Date().toISOString()],
    );
    throw Object.assign(new Error('Agent budget exhausted'), { status: 429, code: 'budget' });
  }

  const args = (input.args ?? {}) as Record<string, unknown>;
  const argsHash = hashArgs(args);
  const fingerprint = toolFingerprint(tool.name, argsHash);
  const prior = await listToolCalls(input.tenantId, input.runId);
  const fingerprints = prior.map((row) =>
    toolFingerprint(String(row.tool_name), String(row.args_hash ?? hashArgs(row.args_json))),
  );
  if (detectLoopRepeat(fingerprints, fingerprint)) {
    throw Object.assign(new Error('Agent loop repeat detected'), { status: 429, code: 'loop' });
  }

  if (tier === 'ACT' && tool.requireProvenance) {
    const seed = String(
      input.provenanceText ?? args.evidence ?? args.reason ?? args.ip ?? args.repo ?? '',
    );
    if (seed.length < 8 || !provenanceOverlaps(args, seed)) {
      throw Object.assign(new Error('ACT args lack provenance overlap (≥8 chars)'), {
        status: 400,
        code: 'provenance',
      });
    }
  }

  let approvalId: string | null = null;
  let resultPayload: unknown = null;
  let resultStatus = 'ok';

  if (tier === 'ACT') {
    // Zero unapproved ACT: never call adapters here — only park SEAL approval.
    const beforeWaf = FakeWaf.stats().applyCount;
    const beforeGh = FakeGithub.stats().applyCount;
    const approval = await createApproval({
      tenantId: input.tenantId,
      sourceType: 'agent',
      sourceId: input.runId,
      args,
      actionTier: tool.name === 'open_github_pr' ? 'contain' : 'contain',
      requestedBy: input.createdBy,
      provenance: { tool: tool.name },
    });
    approvalId = approval.id;
    resultPayload = { awaiting_approval: approvalId, applyCountGuard: { waf: beforeWaf, github: beforeGh } };
    resultStatus = 'awaiting_approval';
    await exec(
      `UPDATE agent_runs SET state = 'awaiting_approval', updated_at = $3 WHERE tenant_id = $1 AND id = $2`,
      [input.tenantId, input.runId, new Date().toISOString()],
    );
    if (FakeWaf.stats().applyCount !== beforeWaf || FakeGithub.stats().applyCount !== beforeGh) {
      throw new Error('Invariant violated: ACT parked but adapter apply counted');
    }
  } else {
    const raw = await executeReadOrPropose(tool.name, args, {
      tenantId: input.tenantId,
      runId: input.runId,
      incidentId: run.incident_id ? String(run.incident_id) : null,
    });
    const { truncated, result } = truncateToolResult(redactSecrets(raw));
    resultPayload = result;
    resultStatus = truncated ? 'truncated' : 'ok';
  }

  const id = randomUUID();
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO tool_calls
       (id, tenant_id, run_id, tier, tool_name, args_json, result_json, provenance, created_at, args_hash, result_status)
     VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb,$9,$10,$11)`,
    [
      id,
      input.tenantId,
      input.runId,
      tier,
      tool.name,
      JSON.stringify(args),
      resultPayload == null ? null : JSON.stringify(resultPayload),
      JSON.stringify({ approvalId, tool: tool.name }),
      now,
      argsHash,
      resultStatus,
    ],
  );

  // WP-5.9: server tariff only — never use client-supplied costUsd.
  const cost = toolCostUsd(tier);
  await exec(
    `UPDATE agent_runs
        SET step_count = step_count + 1,
            cost_usd = cost_usd + $3,
            updated_at = $4,
            state = CASE WHEN $5::text = 'ACT' THEN state ELSE COALESCE(
              (SELECT state FROM agent_runs WHERE id = $2), 'running'
            ) END
      WHERE tenant_id = $1 AND id = $2`,
    [input.tenantId, input.runId, cost, now, tier],
  );

  return {
    id,
    approvalId,
    tier,
    toolName: tool.name,
    resultStatus,
    result: resultPayload,
    costUsd: cost,
    createdAt: now,
  };
}

/**
 * After a second party approves, resume the awaiting ACT through SEAL gate.
 * Adapter apply counters must stay at zero until this path consumes the token.
 */
export async function resumeAfterApproval(input: {
  tenantId: string;
  runId: string;
  approvalId: string;
  tokenHmac: string;
  resumedBy: string;
}) {
  const run = await getAgentRun(input.tenantId, input.runId);
  if (!run) throw Object.assign(new Error('Agent run not found'), { status: 404 });
  if (run.state !== 'awaiting_approval') {
    throw Object.assign(new Error(`Run is ${run.state}, expected awaiting_approval`), { status: 409 });
  }

  const approval = await getApproval(input.tenantId, input.approvalId);
  if (!approval) throw Object.assign(new Error('Approval not found'), { status: 404 });
  if (approval.sourceType !== 'agent' || approval.sourceId !== input.runId) {
    throw Object.assign(new Error('Approval not bound to this agent run'), { status: 403, code: 'seal' });
  }

  const pending = await q1(
    `SELECT * FROM tool_calls
      WHERE tenant_id = $1 AND run_id = $2 AND result_status = 'awaiting_approval'
      ORDER BY created_at DESC LIMIT 1`,
    [input.tenantId, input.runId],
  );
  if (!pending) throw Object.assign(new Error('No pending ACT tool call'), { status: 409 });

  const toolName = String(pending.tool_name) as AgentToolName;
  const args = (typeof pending.args_json === 'string'
    ? JSON.parse(pending.args_json)
    : pending.args_json) as Record<string, unknown>;

  const executionId = await ensureAgentSealExecution(input.tenantId, input.resumedBy, input.runId);
  const step = actStepForTool(toolName, args);

  const sealed = await executeSealedPlaybook({
    tenantId: input.tenantId,
    executionId,
    mode: 'live',
    steps: [step],
    approval: {
      id: input.approvalId,
      tokenHmac: input.tokenHmac,
      args,
    },
  });

  const now = new Date().toISOString();
  await exec(
    `UPDATE tool_calls
        SET result_json = $3::jsonb, result_status = 'applied'
      WHERE tenant_id = $1 AND id = $2`,
    [input.tenantId, pending.id, JSON.stringify({ sealed, applied: true })],
  );
  await exec(
    `UPDATE agent_runs SET state = 'running', updated_at = $3 WHERE tenant_id = $1 AND id = $2`,
    [input.tenantId, input.runId, now],
  );

  return { runId: input.runId, toolCallId: pending.id, sealed };
}

export async function completeAgentRun(
  tenantId: string,
  id: string,
  state: 'completed' | 'cancelled' | 'failed' = 'completed',
) {
  const now = new Date().toISOString();
  await exec(
    `UPDATE agent_runs SET state = $3, updated_at = $4 WHERE tenant_id = $1 AND id = $2`,
    [tenantId, id, state, now],
  );
  return getAgentRun(tenantId, id);
}

export type ScriptedInvestigateStep = {
  toolName: string;
  args?: unknown;
  provenanceText?: string;
};

/**
 * Bounded scripted investigate loop (Phase 5 eng deepening).
 * Drives ToolRegistry via recordToolCall until finish / ACT pause / budget / repeat / plan end.
 * Not an LLM planner — operators or evals supply the step plan.
 */
export async function runScriptedInvestigate(input: {
  tenantId: string;
  runId: string;
  createdBy: string;
  steps: ScriptedInvestigateStep[];
}) {
  if (!Array.isArray(input.steps) || input.steps.length === 0) {
    throw Object.assign(new Error('steps array required'), { status: 400, code: 'steps_required' });
  }
  if (input.steps.length > AGENT_DEFAULTS.maxSteps) {
    throw Object.assign(new Error(`steps exceed maxSteps (${AGENT_DEFAULTS.maxSteps})`), {
      status: 400,
      code: 'steps_cap',
    });
  }

  const outcomes: Array<{
    toolName: string;
    ok: boolean;
    code?: string;
    call?: Awaited<ReturnType<typeof recordToolCall>>;
    error?: string;
  }> = [];

  for (const step of input.steps) {
    const run = await getAgentRun(input.tenantId, input.runId);
    if (!run) throw Object.assign(new Error('Agent run not found'), { status: 404 });
    if (run.state === 'completed' || run.state === 'cancelled' || run.state === 'failed') {
      break;
    }
    if (run.state === 'paused' || run.state === 'awaiting_approval') {
      break;
    }
    try {
      const call = await recordToolCall({
        tenantId: input.tenantId,
        runId: input.runId,
        createdBy: input.createdBy,
        toolName: step.toolName,
        args: step.args,
        provenanceText: step.provenanceText,
      });
      outcomes.push({ toolName: step.toolName, ok: true, call });
      if (step.toolName === 'finish_investigation') break;
      if (call.resultStatus === 'awaiting_approval') break;
    } catch (e) {
      const code = (e as { code?: string }).code;
      outcomes.push({
        toolName: step.toolName,
        ok: false,
        code,
        error: e instanceof Error ? e.message : String(e),
      });
      if (code === 'budget' || code === 'loop') break;
      throw e;
    }
  }

  return {
    run: await getAgentRun(input.tenantId, input.runId),
    outcomes,
    note: 'Scripted ToolRegistry loop — not LLM investigate; ACT still SEAL-gated.',
  };
}

/**
 * Plan + execute an investigation (heuristic by default; LLM when SPECTRA_AGENT_LLM=1).
 * Reuses runScriptedInvestigate; ACT never auto-planned.
 */
export async function runPlannedInvestigate(input: {
  tenantId: string;
  runId: string;
  createdBy: string;
  mode?: 'heuristic' | 'llm';
}) {
  const run = await getAgentRun(input.tenantId, input.runId);
  if (!run) throw Object.assign(new Error('Agent run not found'), { status: 404 });
  const { planInvestigation } = await import('./planner');
  const planned = await planInvestigation({
    mode: input.mode ?? 'heuristic',
    ctx: {
      tenantId: input.tenantId,
      runId: input.runId,
      incidentId: run.incident_id ? String(run.incident_id) : null,
    },
  });
  const result = await runScriptedInvestigate({
    tenantId: input.tenantId,
    runId: input.runId,
    createdBy: input.createdBy,
    steps: planned.steps,
  });
  return {
    ...result,
    planner: { source: planned.source, note: planned.note, stepCount: planned.steps.length },
    note: `${planned.note} Executed via ToolRegistry; ACT still SEAL-gated.`,
  };
}

export { listTools };
