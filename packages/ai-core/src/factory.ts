import type { AiConfig, AiProvider } from './types';
import { loadAiConfig } from './types';
import { NullAiProvider } from './providers/nullProvider';
import { OpenAiCompatibleProvider } from './providers/openaiCompatible';
import { OllamaProvider } from './providers/ollama';

/**
 * Create provider from config. When triage/explain disabled or provider is null,
 * returns NullAiProvider (fail-closed).
 */
export function createAiProvider(config: AiConfig = loadAiConfig()): AiProvider {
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
