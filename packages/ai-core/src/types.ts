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
  /** The sidecar's shared token (AI_PYTHON_TOKEN). Sent with every sidecar call when set. */
  pythonToken?: string;
};

export type ChatMessage = {
  role: 'system' | 'user' | 'assistant';
  content: string;
};

/**
 * Where a piece of text came from (P1, QUARANTINE-GATE). Only `system` and `operator` text may carry
 * instructions to a model; everything else is data, whatever it says.
 */
export type SpanProvenance = 'system' | 'operator' | 'finding' | 'code' | 'dependency' | 'ticket' | 'traffic' | 'alert' | 'reply';

export type GateSpan = {
  text: string;
  provenance: SpanProvenance;
  /** What the model is told the span is: "finding f1". */
  label?: string;
  /** Where in the upload it was read, so a hostile span can become a finding at that place. */
  path?: string | null;
  line?: number | null;
};

export type AiCallKind = 'triage' | 'validator' | 'explain' | 'score';

/** The small JSON shape the gate checks a reply against: a type, required keys, and the same for children. */
export type ReplyShape = {
  type?: 'object' | 'array' | 'string' | 'number' | 'boolean';
  required?: string[];
  properties?: Record<string, ReplyShape>;
  items?: ReplyShape;
};

/**
 * Options for one completion. `gate` says what the call is and where its text came from; providers
 * that talk to a model directly ignore it, so a caller that passes it behaves exactly as before
 * unless the call goes through the gateway.
 */
export type CompletionOptions = {
  temperature?: number;
  gate?: { kind: AiCallKind; spans: GateSpan[]; shape?: ReplyShape };
};

export type CompletionUsage = { tokensIn?: number; tokensOut?: number };

/** Dependency-inverted LLM boundary (DIP). */
export interface AiProvider {
  readonly kind: AiProviderKind;
  completeText(messages: ChatMessage[], opts?: CompletionOptions): Promise<string>;
  completeJson<T>(messages: ChatMessage[], opts?: CompletionOptions): Promise<T>;
  /** The reply and the token counts the provider reported, for the call record. */
  completeTextWithUsage?(messages: ChatMessage[], opts?: CompletionOptions): Promise<{ text: string; usage: CompletionUsage }>;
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
    pythonToken: env.AI_PYTHON_TOKEN || undefined,
  };
}
