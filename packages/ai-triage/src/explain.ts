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
    const system =
      'You write a short security changelog narrative for engineers. ' +
      'Do not invent fixes. Use only the provided change list. Markdown section body only (no H1).';
    const text = await provider.completeText(
      [
        { role: 'system', content: system },
        { role: 'user', content: JSON.stringify({ changes }) },
      ],
      {
        gate: {
          kind: 'explain',
          spans: [
            { text: system, provenance: 'system' },
            ...changes.map((c) => ({ text: JSON.stringify(c), provenance: 'finding' as const, label: `change for ${c.findingId}`, path: c.file || null })),
          ],
        },
      }
    );
    const trimmed = text.trim();
    return trimmed ? trimmed.slice(0, 4000) : null;
  } catch {
    return null;
  }
}
