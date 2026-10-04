export type AiProviderKind = 'null' | 'openai' | 'ollama';

export type AiConfig = {
  triageEnabled: boolean;
  explainEnabled: boolean;
  provider: AiProviderKind;
  baseUrl?: string;
  apiKey?: string;
  model: string;
  timeoutMs: number;
  /** Prefer Python sklearn sidecar for advisory scores when reachable. */
  pythonEnabled: boolean;
  pythonUrl?: string;
};

export type ChatMessage = {
  role: 'system' | 'user' | 'assistant';
  content: string;
};

/** Dependency-inverted LLM boundary (DIP). */
export interface AiProvider {
  readonly kind: AiProviderKind;
  completeText(messages: ChatMessage[], opts?: { temperature?: number }): Promise<string>;
  completeJson<T>(messages: ChatMessage[], opts?: { temperature?: number }): Promise<T>;
}

export function loadAiConfig(env: NodeJS.ProcessEnv = process.env): AiConfig {
  const providerRaw = (env.AI_PROVIDER || 'null').toLowerCase();
  const provider: AiProviderKind =
    providerRaw === 'openai' || providerRaw === 'ollama' ? providerRaw : 'null';

  return {
    triageEnabled: env.AI_TRIAGE_ENABLED === 'true',
    explainEnabled: env.AI_EXPLAIN_ENABLED === 'true',
    provider,
    baseUrl: env.AI_BASE_URL || undefined,
    apiKey: env.AI_API_KEY || undefined,
    model: env.AI_MODEL || 'gpt-4o-mini',
    timeoutMs: Number(env.AI_TIMEOUT_MS || 20000),
    pythonEnabled: env.AI_PYTHON_ENABLED === 'true',
    pythonUrl: env.AI_PYTHON_URL || 'http://127.0.0.1:5001',
  };
}
