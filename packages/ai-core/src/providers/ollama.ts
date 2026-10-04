import type { AiConfig, AiProvider, ChatMessage } from '../types';

function extractJson(text: string): unknown {
  const trimmed = text.trim();
  const fence = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/);
  const body = fence ? fence[1].trim() : trimmed;
  return JSON.parse(body);
}

/** Local Ollama `/api/chat` provider. */
export class OllamaProvider implements AiProvider {
  readonly kind = 'ollama' as const;

  constructor(private readonly config: AiConfig) {}

  private endpoint(): string {
    const base = (this.config.baseUrl || 'http://127.0.0.1:11434').replace(/\/$/, '');
    return `${base}/api/chat`;
  }

  private async chat(messages: ChatMessage[], temperature = 0.1): Promise<string> {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.config.timeoutMs);
    try {
      const res = await fetch(this.endpoint(), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: this.config.model || 'llama3.2',
          stream: false,
          options: { temperature },
          messages,
        }),
        signal: ctrl.signal,
      });
      if (!res.ok) {
        const errText = await res.text().catch(() => res.statusText);
        throw new Error(`Ollama error ${res.status}: ${errText.slice(0, 200)}`);
      }
      const data = (await res.json()) as { message?: { content?: string } };
      const content = data.message?.content;
      if (!content) throw new Error('Empty Ollama response');
      return content;
    } finally {
      clearTimeout(timer);
    }
  }

  completeText(messages: ChatMessage[], opts?: { temperature?: number }): Promise<string> {
    return this.chat(messages, opts?.temperature ?? 0.2);
  }

  async completeJson<T>(messages: ChatMessage[], opts?: { temperature?: number }): Promise<T> {
    const text = await this.chat(
      [
        ...messages,
        { role: 'system', content: 'Respond with a single valid JSON object only. No markdown.' },
      ],
      opts?.temperature ?? 0.1
    );
    return extractJson(text) as T;
  }
}
