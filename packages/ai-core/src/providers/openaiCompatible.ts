import type { AiConfig, AiProvider, ChatMessage, CompletionOptions, CompletionUsage } from '../types';

function extractJson(text: string): unknown {
  const trimmed = text.trim();
  const fence = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/);
  const body = fence ? fence[1].trim() : trimmed;
  return JSON.parse(body);
}

/** OpenAI-compatible Chat Completions (also works with many gateways). */
export class OpenAiCompatibleProvider implements AiProvider {
  readonly kind = 'openai' as const;

  constructor(private readonly config: AiConfig) {}

  private endpoint(): string {
    const base = (this.config.baseUrl || 'https://api.openai.com/v1').replace(/\/$/, '');
    return `${base}/chat/completions`;
  }

  private async chat(messages: ChatMessage[], temperature = 0.1): Promise<string> {
    return (await this.chatWithUsage(messages, temperature)).text;
  }

  private async chatWithUsage(messages: ChatMessage[], temperature = 0.1): Promise<{ text: string; usage: CompletionUsage }> {
    if (!this.config.apiKey) {
      throw new Error('AI_API_KEY required for openai provider');
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.config.timeoutMs);
    try {
      const res = await fetch(this.endpoint(), {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${this.config.apiKey}`,
        },
        body: JSON.stringify({
          model: this.config.model,
          temperature,
          messages,
        }),
        signal: ctrl.signal,
      });
      if (!res.ok) {
        const errText = await res.text().catch(() => res.statusText);
        throw new Error(`OpenAI-compatible error ${res.status}: ${errText.slice(0, 200)}`);
      }
      const data = (await res.json()) as {
        choices?: Array<{ message?: { content?: string } }>;
        usage?: { prompt_tokens?: number; completion_tokens?: number };
      };
      const content = data.choices?.[0]?.message?.content;
      if (!content) throw new Error('Empty model response');
      return { text: content, usage: { tokensIn: data.usage?.prompt_tokens, tokensOut: data.usage?.completion_tokens } };
    } finally {
      clearTimeout(timer);
    }
  }

  completeText(messages: ChatMessage[], opts?: CompletionOptions): Promise<string> {
    return this.chat(messages, opts?.temperature ?? 0.2);
  }

  completeTextWithUsage(messages: ChatMessage[], opts?: CompletionOptions): Promise<{ text: string; usage: CompletionUsage }> {
    return this.chatWithUsage(messages, opts?.temperature ?? 0.2);
  }

  async completeJson<T>(messages: ChatMessage[], opts?: CompletionOptions): Promise<T> {
    const text = await this.chat(
      [
        ...messages,
        {
          role: 'system',
          content: 'Respond with a single valid JSON object only. No markdown.',
        },
      ],
      opts?.temperature ?? 0.1
    );
    return extractJson(text) as T;
  }
}
