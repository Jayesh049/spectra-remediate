import type { AiConfig, AiProvider } from '@aisecurity/ai-core';
import { createInnerAiProvider, loadAiConfig } from '@aisecurity/ai-core';
import { explainSecurityChanges } from './explain';
import { heuristicTriage } from './heuristicTriage';
import { llmTriage } from './llmTriage';
import { pythonMlTriage, type PythonTriageOptions } from './pythonMlTriage';
import type { AiFindingMeta, ExplainChangeInput, TriageCandidate } from './types';

export type { AiFindingMeta, ExplainChangeInput, TriageCandidate, AiTriageSource } from './types';
export { heuristicTriage } from './heuristicTriage';
export { llmTriage } from './llmTriage';
export { pythonMlTriage } from './pythonMlTriage';
export type { PythonTriageOptions } from './pythonMlTriage';

/**
 * What a caller may pass to triage and explain. `python` is set by the API when the gate is on: the
 * sidecar redacts before scoring and every scoring call is recorded. Without it nothing changes.
 */
export type AiCallOptions = {
  config?: AiConfig;
  provider?: AiProvider;
  python?: Pick<PythonTriageOptions, 'redact' | 'onCall'>;
};
export { explainSecurityChanges } from './explain';

/**
 * Public triage entry:
 * 1) Python ML algorithms (when AI_PYTHON_ENABLED) — preferred for scoring
 * 2) LLM triage (when AI_TRIAGE_ENABLED + provider)
 * 3) Heuristic fallback (always fail-closed)
 */
export async function triageFindings(candidates: TriageCandidate[], opts?: AiCallOptions): Promise<AiFindingMeta[]> {
  const config = opts?.config ?? loadAiConfig();

  if (config.pythonEnabled && config.pythonUrl) {
    const py = await pythonMlTriage(candidates, {
      baseUrl: config.pythonUrl,
      timeoutMs: Math.min(config.timeoutMs, 10000),
      token: config.pythonToken,
      redact: opts?.python?.redact,
      onCall: opts?.python?.onCall,
    });
    if (py) return py;
  }

  // Prefer caller-supplied provider (AiGateway from gatedAi). Fallback is inner-only, not a public bypass.
  const provider = opts?.provider ?? createInnerAiProvider(config);
  if (config.triageEnabled && provider.kind !== 'null') {
    return llmTriage(candidates, provider, {
      model: config.model,
      validate: true,
    });
  }

  return heuristicTriage(candidates);
}

export async function maybeExplainChanges(changes: ExplainChangeInput[], opts?: AiCallOptions): Promise<string | null> {
  const config = opts?.config ?? loadAiConfig();
  if (!config.explainEnabled) return null;
  const provider = opts?.provider ?? createInnerAiProvider(config);
  return explainSecurityChanges(changes, provider);
}
