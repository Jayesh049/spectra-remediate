import type { AiFindingMeta } from '@aisecurity/ai-triage';
import { triageFindings } from '@aisecurity/ai-triage';
import type { PhaseReviewer, ReviewContext, ReviewLine } from '../review/types';
import { gatedAi, type GateContext } from './gateway';

/**
 * Advisory PhaseReviewer — surfaces triage rationale in codebase review.
 * Does not invent Layer D findings; scores already-scanned security lines.
 */
export function createAiTriagePhaseReviewer(metasByKey: Map<string, AiFindingMeta>): PhaseReviewer {
  return {
    phase: 'A',
    taskId: 'phase_a_ai_triage',
    title: 'Phase A — AI triage enrichment (advisory)',
    review(ctx: ReviewContext): ReviewLine[] {
      // Prefer attaching notes for files already in Phase A style; empty if no metas
      if (!metasByKey.size) return [];
      const lines: ReviewLine[] = [];
      for (const [key, meta] of metasByKey) {
        const [file, lineStr] = key.split(':');
        const line = Number(lineStr) || 1;
        if (!ctx.files[file]) continue;
        lines.push({
          phase: 'A',
          severity: meta.likelyFalsePositive ? 'low' : 'medium',
          type: 'quality',
          stack: ctx.inventory.stackProfile.backend !== 'none' ? ctx.inventory.stackProfile.backend : 'source',
          file,
          line,
          title: `AI triage · confidence ${(meta.confidence * 100).toFixed(0)}% · rank #${meta.priorityRank}`,
          whatIsWrong: meta.rationale,
          fixRequired: meta.likelyFalsePositive
            ? 'Likely false positive — verify before remediating; template fix still available.'
            : 'Prioritize template remediation; AI does not change the patch adapters.',
          snippet: `> AI ${meta.provider}: confidence=${meta.confidence} fp=${meta.likelyFalsePositive}`,
          lineContent: meta.rationale,
        });
      }
      return lines.slice(0, 12);
    },
  };
}

export async function runFindingTriage(
  rows: Array<{
    id: string;
    type: string;
    severity: string;
    title: string;
    description: string;
    file?: string | null;
    line?: number | null;
    source: string;
  }>,
  files: Record<string, string>,
  /** Who and which project the calls are for. With the gate on, calls are recorded against them. */
  context?: GateContext
): Promise<Map<string, AiFindingMeta>> {
  const candidates = rows.map((r) => {
    let snippet = r.description;
    if (r.file && files[r.file] && r.line) {
      const lines = files[r.file].split(/\r?\n/);
      const idx = Math.max(0, (r.line || 1) - 1);
      snippet = lines.slice(Math.max(0, idx - 1), idx + 2).join('\n');
    }
    return {
      id: r.id,
      type: r.type,
      severity: r.severity,
      title: r.title,
      description: r.description,
      file: r.file,
      line: r.line,
      source: r.source,
      snippet,
    };
  });

  const metas = await triageFindings(candidates, await gatedAi(context));
  const byId = new Map<string, AiFindingMeta>();
  candidates.forEach((c, i) => byId.set(c.id, metas[i]));
  return byId;
}
