import type { AiConfig, AiProvider } from './types';
import { loadAiConfig } from './types';
import { NullAiProvider } from './providers/nullProvider';
import { OpenAiCompatibleProvider } from './providers/openaiCompatible';
import { OllamaProvider } from './providers/ollama';

/**
 * Raw inner provider for AiGateway only (WP-2.4 / B1).
 * Never call this from product routes without wrapping in AiGateway via apps/api gatedAi.
 */
export function createInnerAiProvider(config: AiConfig = loadAiConfig()): AiProvider {
  const needsNetwork = config.triageEnabled || config.explainEnabled;
  if (!needsNetwork || config.provider === 'null') {
    return new NullAiProvider();
  }
  if (config.provider === 'ollama') {
    return new OllamaProvider(config);
  }
  if (config.provider === 'openai') {
    return new OpenAiCompatibleProvider(config);
  }
  return new NullAiProvider();
}

/**
 * @deprecated Product code must use apps/api `gatedAi` → AiGateway → createInnerAiProvider.
 * Ungated network providers are refused: returns NullAiProvider unless SPECTRA_ALLOW_UNGATED_AI=1
 * (tests / emergency only).
 */
export function createAiProvider(
  config: AiConfig = loadAiConfig(),
  env: NodeJS.ProcessEnv = process.env,
): AiProvider {
  const needsNetwork = (config.triageEnabled || config.explainEnabled) && config.provider !== 'null';
  if (needsNetwork && env.SPECTRA_ALLOW_UNGATED_AI !== '1') {
    // Fail closed: never hand a live network provider to callers that bypassed the gate.
    return new NullAiProvider();
  }
  return createInnerAiProvider(config);
}
