import type { AiProvider } from '@aisecurity/ai-core';
import type { ExplainChangeInput } from './types';

/**
 * Optional narrative for SECURITY_CHANGES.md.
 * Templates remain the patch authority; this only adds prose.
 */
export async function explainSecurityChanges(
  changes: ExplainChangeInput[],
  provider: AiProvider
): Promise<string | null> {
  if (!changes.length || provider.kind === 'null') return null;
  try {
    const text = await provider.completeText([
      {
        role: 'system',
        content:
          'You write a short security changelog narrative for engineers. ' +
          'Do not invent fixes. Use only the provided change list. Markdown section body only (no H1).',
      },
      {
        role: 'user',
        content: JSON.stringify({ changes }),
      },
    ]);
    const trimmed = text.trim();
    return trimmed ? trimmed.slice(0, 4000) : null;
  } catch {
    return null;
  }
}
