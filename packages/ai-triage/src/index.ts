import type { AiConfig, AiProvider } from '@aisecurity/ai-core';
import { createAiProvider, loadAiConfig } from '@aisecurity/ai-core';
import { explainSecurityChanges } from './explain';
import { heuristicTriage } from './heuristicTriage';
import { llmTriage } from './llmTriage';
import { pythonMlTriage } from './pythonMlTriage';
import type { AiFindingMeta, ExplainChangeInput, TriageCandidate } from './types';

export type { AiFindingMeta, ExplainChangeInput, TriageCandidate, AiTriageSource } from './types';
export { heuristicTriage } from './heuristicTriage';
export { llmTriage } from './llmTriage';
export { pythonMlTriage } from './pythonMlTriage';
export { explainSecurityChanges } from './explain';

/**
 * Public triage entry:
 * 1) Python ML algorithms (when AI_PYTHON_ENABLED) — preferred for scoring
 * 2) LLM triage (when AI_TRIAGE_ENABLED + provider)
 * 3) Heuristic fallback (always fail-closed)
 */
export async function triageFindings(
  candidates: TriageCandidate[],
  opts?: { config?: AiConfig; provider?: AiProvider }
): Promise<AiFindingMeta[]> {
  const config = opts?.config ?? loadAiConfig();

  if (config.pythonEnabled && config.pythonUrl) {
    const py = await pythonMlTriage(candidates, {
      baseUrl: config.pythonUrl,
      timeoutMs: Math.min(config.timeoutMs, 10000),
    });
    if (py) return py;
  }

  const provider = opts?.provider ?? createAiProvider(config);
  if (config.triageEnabled && provider.kind !== 'null') {
    return llmTriage(candidates, provider, {
      model: config.model,
      validate: true,
    });
  }

  return heuristicTriage(candidates);
}

export async function maybeExplainChanges(
  changes: ExplainChangeInput[],
  opts?: { config?: AiConfig; provider?: AiProvider }
): Promise<string | null> {
  const config = opts?.config ?? loadAiConfig();
  if (!config.explainEnabled) return null;
  const provider = opts?.provider ?? createAiProvider(config);
  return explainSecurityChanges(changes, provider);
}
