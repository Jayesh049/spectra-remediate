/**
 * Phase 5 investigation planner (optional follow-on over ToolRegistry).
 * Default path is a deterministic heuristic. When SPECTRA_AGENT_LLM=1 and gatedAi
 * returns a usable JSON plan, that plan is used; otherwise heuristic wins fail-closed.
 * ACT tools are never auto-included — humans/operators park ACT via explicit invoke.
 */
import { getTool, listTools, type AgentToolName } from './registry';
import type { ScriptedInvestigateStep } from './store';
import { AGENT_DEFAULTS } from './loop';

export type PlannerMode = 'heuristic' | 'llm';

export interface PlanContext {
  tenantId: string;
  runId: string;
  incidentId?: string | null;
  findingHint?: string | null;
}

function knownReadPropose(name: string): boolean {
  const t = getTool(name);
  return Boolean(t && (t.tier === 'READ' || t.tier === 'PROPOSE'));
}

/** Deterministic first-hour investigation plan — no ACT. */
export function planInvestigationHeuristic(ctx: PlanContext): ScriptedInvestigateStep[] {
  const steps: ScriptedInvestigateStep[] = [];
  if (ctx.incidentId) {
    steps.push({ toolName: 'get_incident', args: { incidentId: ctx.incidentId } });
    steps.push({ toolName: 'list_incident_alerts', args: {} });
  }
  steps.push({ toolName: 'list_findings', args: { limit: 10 } });
  steps.push({ toolName: 'query_events', args: { query: 'severity:high', limit: 10 } });
  steps.push({
    toolName: 'propose_fix',
    args: {
      findingId: ctx.findingHint ?? 'top',
      summary: ctx.incidentId
        ? `Draft remediation for incident ${ctx.incidentId}`
        : 'Draft remediation for top findings',
    },
  });
  steps.push({
    toolName: 'finish_investigation',
    args: {
      narrative: ctx.incidentId
        ? `Heuristic investigate concluded for incident ${ctx.incidentId} (READ/PROPOSE only; ACT not auto-planned).`
        : 'Heuristic investigate concluded (READ/PROPOSE only; ACT not auto-planned).',
    },
  });
  return steps.slice(0, AGENT_DEFAULTS.maxSteps);
}

/**
 * Validate a model- or client-supplied plan: only declared READ/PROPOSE tools,
 * must end with finish_investigation, capped at maxSteps.
 */
export function sanitizePlan(raw: unknown): ScriptedInvestigateStep[] {
  if (!Array.isArray(raw)) {
    throw Object.assign(new Error('plan must be an array of steps'), { status: 400, code: 'plan_shape' });
  }
  const out: ScriptedInvestigateStep[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const toolName = String((item as { toolName?: string }).toolName ?? '');
    if (!knownReadPropose(toolName)) {
      // Drop unknown and ACT — never auto-plan ACT.
      continue;
    }
    out.push({
      toolName,
      args: (item as { args?: unknown }).args,
      provenanceText: (item as { provenanceText?: string }).provenanceText,
    });
    if (out.length >= AGENT_DEFAULTS.maxSteps) break;
  }
  if (out.length === 0) {
    throw Object.assign(new Error('plan produced no allowed READ/PROPOSE steps'), {
      status: 400,
      code: 'plan_empty',
    });
  }
  const last = out[out.length - 1]!;
  if (last.toolName !== 'finish_investigation') {
    out.push({
      toolName: 'finish_investigation',
      args: { narrative: 'Planner appended finish_investigation.' },
    });
  }
  return out.slice(0, AGENT_DEFAULTS.maxSteps);
}

function parseJsonPlan(text: string): unknown {
  const trimmed = text.trim();
  const fence = /```(?:json)?\s*([\s\S]*?)```/i.exec(trimmed);
  const body = fence ? fence[1]!.trim() : trimmed;
  const start = body.indexOf('[');
  const end = body.lastIndexOf(']');
  if (start < 0 || end < start) throw new Error('no JSON array in model reply');
  return JSON.parse(body.slice(start, end + 1));
}

/**
 * Attempt gatedAi JSON tool plan; fall back to heuristic on any refusal/error.
 */
export async function planInvestigation(input: {
  mode: PlannerMode;
  ctx: PlanContext;
}): Promise<{ steps: ScriptedInvestigateStep[]; source: 'heuristic' | 'llm'; note: string }> {
  if (input.mode !== 'llm' || process.env.SPECTRA_AGENT_LLM !== '1') {
    return {
      steps: planInvestigationHeuristic(input.ctx),
      source: 'heuristic',
      note: 'Heuristic planner (SPECTRA_AGENT_LLM off or mode≠llm).',
    };
  }

  try {
    const { gatedAi } = await import('../ai/gateway');
    const opts = await gatedAi({
      tenantId: input.ctx.tenantId,
      userId: null,
      projectId: null,
    });
    const provider = opts?.provider as
      | { complete?: (p: string) => Promise<{ text?: string } | string>; chat?: (p: string) => Promise<string> }
      | undefined;
    if (!provider || (typeof provider.complete !== 'function' && typeof provider.chat !== 'function')) {
      return {
        steps: planInvestigationHeuristic(input.ctx),
        source: 'heuristic',
        note: 'LLM planner unavailable — heuristic fallback.',
      };
    }
    const catalog = listTools()
      .filter((t) => t.tier === 'READ' || t.tier === 'PROPOSE')
      .map((t) => `${t.name} (${t.tier})`)
      .join(', ');
    const prompt = [
      'You plan a SPECTRA Phase 5 investigation.',
      'Return ONLY a JSON array of { "toolName", "args" } steps.',
      'Allowed tools:',
      catalog,
      'Never include ACT tools (block_ip, open_github_pr).',
      'End with finish_investigation.',
      `Incident id: ${input.ctx.incidentId ?? 'none'}`,
      `Run id: ${input.ctx.runId}`,
    ].join('\n');
    const reply =
      typeof provider.complete === 'function'
        ? await provider.complete(prompt)
        : await provider.chat!(prompt);
    const text = typeof reply === 'string' ? reply : String((reply as { text?: string })?.text ?? '');
    const steps = sanitizePlan(parseJsonPlan(text));
    return {
      steps,
      source: 'llm',
      note: 'LLM planner via gatedAi (ACT excluded by sanitize).',
    };
  } catch {
    return {
      steps: planInvestigationHeuristic(input.ctx),
      source: 'heuristic',
      note: 'LLM planner failed — heuristic fallback.',
    };
  }
}

export type { AgentToolName };
