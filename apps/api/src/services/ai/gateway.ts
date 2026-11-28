/**
 * The options the API passes to triage and explain (P1, QUARANTINE-GATE, 13 October 2026).
 *
 * With ALG_QUARANTINE_GATE_ENABLED off this returns undefined, and the callers run exactly as they
 * did before the gate existed: the same provider, the same requests, no records.
 *
 * With it on:
 *  - every model call goes through AiGateway, which asks the Python sidecar to prepare and judge it;
 *  - the sidecar's own scoring is asked to redact first, and is recorded;
 *  - a settings file that cannot be read turns the AI plane off for the call (heuristic triage, no
 *    changelog paragraph) and says why in the audit chain, rather than calling a model ungated.
 */
import crypto from 'node:crypto';
import { AiGateway, createAiProvider, loadAiConfig, scrub } from '@aisecurity/ai-core';
import type { AiCallOptions } from '@aisecurity/ai-triage';
import { algorithmEnabled, loadQuarantineGateSettings, type QuarantineGateSettings } from '../algorithms/settings';
import { callsToday, raisePromptInjectionFindings, recordCall, type GateContext } from './gateCalls';

export type { GateContext } from './gateCalls';

export async function gatedAi(ctx: GateContext | undefined, env: NodeJS.ProcessEnv = process.env): Promise<AiCallOptions | undefined> {
  if (!ctx || !algorithmEnabled('quarantine-gate', env)) return undefined;
  const config = loadAiConfig(env);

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

  const record = (call: Parameters<typeof recordCall>[1]) => recordCall(ctx, call);
  const inner = createAiProvider(config);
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
