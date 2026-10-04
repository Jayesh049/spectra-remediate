import type { AiProvider, ChatMessage } from '../types';

/** Fail-closed provider — never calls the network. */
export class NullAiProvider implements AiProvider {
  readonly kind = 'null' as const;

  async completeText(_messages: ChatMessage[]): Promise<string> {
    throw new Error('AI provider disabled (null)');
  }

  async completeJson<T>(_messages: ChatMessage[]): Promise<T> {
    throw new Error('AI provider disabled (null)');
  }
}
