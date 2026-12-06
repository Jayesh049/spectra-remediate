/**
 * The options the API passes to triage and explain (P1 / WP-2.4 QUARANTINE-GATE).
 *
 * Product rule: every live model call goes through AiGateway when a provider would run.
 * Tenant AI policy can refuse (`refused_by_policy`) without calling a model.
 * When ALG_QUARANTINE_GATE_ENABLED is off, callers still get an inner provider only for
 * NullAiProvider / heuristic paths — network providers require the gate flag on.
 */
import crypto from 'node:crypto';
import { AiGateway, createInnerAiProvider, loadAiConfig, scrub } from '@aisecurity/ai-core';
import type { AiCallOptions } from '@aisecurity/ai-triage';
import { q1 } from '../../db/client';
import { algorithmEnabled, loadQuarantineGateSettings, type QuarantineGateSettings } from '../algorithms/settings';
import { callsToday, raisePromptInjectionFindings, recordCall, type GateContext } from './gateCalls';

export type { GateContext } from './gateCalls';

async function tenantLlmEnabled(tenantId: string): Promise<boolean> {
  const row = await q1<{ llm_enabled: boolean }>(
    `SELECT llm_enabled FROM tenant_ai_policy WHERE tenant_id = $1`,
    [tenantId],
  );
  // No row → default allow (policy created on Settings save).
  return row?.llm_enabled !== false;
}

export async function getTenantAiPolicy(tenantId: string) {
  const row = await q1<{
    llm_enabled: boolean;
    debug_retain_prompts: boolean;
    preferred_model_class: string;
    updated_at: string;
  }>(`SELECT * FROM tenant_ai_policy WHERE tenant_id = $1`, [tenantId]);
  return (
    row ?? {
      llm_enabled: true,
      debug_retain_prompts: false,
      preferred_model_class: 'small',
      updated_at: null as string | null,
    }
  );
}

export async function upsertTenantAiPolicy(input: {
  tenantId: string;
  llmEnabled?: boolean;
  debugRetainPrompts?: boolean;
  preferredModelClass?: 'small' | 'large';
}) {
  const { exec } = await import('../../db/client');
  const now = new Date().toISOString();
  const current = await getTenantAiPolicy(input.tenantId);
  const llmEnabled = input.llmEnabled ?? current.llm_enabled ?? true;
  const debugRetain = input.debugRetainPrompts ?? current.debug_retain_prompts ?? false;
  const modelClass = input.preferredModelClass ?? (current.preferred_model_class as 'small' | 'large') ?? 'small';
  await exec(
    `INSERT INTO tenant_ai_policy (tenant_id, llm_enabled, debug_retain_prompts, preferred_model_class, updated_at)
     VALUES ($1,$2,$3,$4,$5)
     ON CONFLICT (tenant_id) DO UPDATE SET
       llm_enabled = EXCLUDED.llm_enabled,
       debug_retain_prompts = EXCLUDED.debug_retain_prompts,
       preferred_model_class = EXCLUDED.preferred_model_class,
       updated_at = EXCLUDED.updated_at`,
    [input.tenantId, llmEnabled, debugRetain, modelClass, now],
  );
  return getTenantAiPolicy(input.tenantId);
}

export async function gatedAi(ctx: GateContext | undefined, env: NodeJS.ProcessEnv = process.env): Promise<AiCallOptions | undefined> {
  if (!ctx) return undefined;
  const config = loadAiConfig(env);

  if (!(await tenantLlmEnabled(ctx.tenantId))) {
    await recordCall(ctx, {
      id: crypto.randomUUID(),
      kind: 'triage',
      provider: config.provider,
      model: config.model,
      promptVersion: 'policy',
      prompt: null,
      reply: null,
      tokensIn: null,
      tokensOut: null,
      latencyMs: 0,
      outcome: 'refused_by_policy',
      reason: 'tenant_ai_policy.llm_enabled is false',
      spansFlagged: 0,
    }).catch(() => undefined);
    return {
      config: { ...config, triageEnabled: false, explainEnabled: false, pythonEnabled: false },
    };
  }

  if (!algorithmEnabled('quarantine-gate', env)) {
    // Gate off: legacy ungated triage (no AiGateway wrap, no ai_calls rows). Tests and pre-gate installs rely on this.
    const inner = createInnerAiProvider(config);
    return { config, provider: inner };
  }

  let settings: QuarantineGateSettings;
  try {
    settings = loadQuarantineGateSettings();
  } catch (error) {
    const off = { ...config, triageEnabled: false, explainEnabled: false, pythonEnabled: false };
    if (config.triageEnabled || config.explainEnabled || config.pythonEnabled) {
      await recordCall(ctx, {
        id: crypto.randomUUID(),
        kind: 'triage',
        provider: config.provider,
        model: config.model,
        promptVersion: 'unreadable',
        prompt: null,
        reply: null,
        tokensIn: null,
        tokensOut: null,
        latencyMs: 0,
        outcome: 'gate_unavailable',
        reason: `the gate settings could not be read, so no model was called: ${scrub(String(error))}`,
        spansFlagged: 0,
      });
    }
    return { config: off };
  }

  const policy = await getTenantAiPolicy(ctx.tenantId);
  const record = (call: Parameters<typeof recordCall>[1]) =>
    recordCall(ctx, {
      ...call,
      modelClass: (policy.preferred_model_class as 'small' | 'large') ?? 'small',
      retainUntil: policy.debug_retain_prompts ? new Date(Date.now() + 7 * 86400_000).toISOString() : null,
    });
  const inner = createInnerAiProvider(config);
  return {
    config,
    python: { redact: true, onCall: record },
    provider:
      inner.kind === 'null'
        ? inner
        : new AiGateway({
            inner,
            model: config.model,
            sidecarUrl: config.pythonUrl ?? 'http://127.0.0.1:5001',
            token: config.pythonToken,
            settings,
            hooks: {
              callsToday: () => callsToday(ctx.tenantId),
              record,
              flagged: async (spans, kind) => {
                await raisePromptInjectionFindings(ctx, spans, kind);
              },
            },
          }),
  };
}
