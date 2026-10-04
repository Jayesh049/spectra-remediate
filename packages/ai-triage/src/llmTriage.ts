import type { AiProvider } from '@aisecurity/ai-core';
import { heuristicTriage } from './heuristicTriage';
import type { AiFindingMeta, TriageCandidate } from './types';

type LlmTriageRow = {
  id: string;
  confidence: number;
  likelyFalsePositive: boolean;
  rationale: string;
};

/**
 * LLM triage with heuristic fallback (fail-closed on errors).
 * Soft authority only — never creates new findings.
 */
export async function llmTriage(
  candidates: TriageCandidate[],
  provider: AiProvider,
  opts?: { model?: string; validate?: boolean }
): Promise<AiFindingMeta[]> {
  const fallback = heuristicTriage(candidates);
  if (!candidates.length || provider.kind === 'null') {
    return fallback;
  }

  try {
    const payload = candidates.map((c) => ({
      id: c.id,
      type: c.type,
      severity: c.severity,
      title: c.title,
      file: c.file,
      line: c.line,
      source: c.source,
      snippet: (c.snippet || c.description || '').slice(0, 400),
    }));

    const result = await provider.completeJson<{ findings: LlmTriageRow[] }>([
      {
        role: 'system',
        content:
          'You are an AppSec triage assistant. Score existing static-analysis findings. ' +
          'Do not invent new vulnerabilities. Return JSON: {"findings":[{"id","confidence" (0-1),' +
          '"likelyFalsePositive" (boolean),"rationale" (short string)}]}',
      },
      {
        role: 'user',
        content: JSON.stringify({ findings: payload }),
      },
    ]);

    const byId = new Map((result.findings || []).map((f) => [f.id, f]));
    let metas: AiFindingMeta[] = candidates.map((c, i) => {
      const row = byId.get(c.id);
      const base = fallback[i];
      if (!row) return base;
      const confidence = Math.max(0.05, Math.min(0.99, Number(row.confidence) || base.confidence));
      return {
        confidence: Number(confidence.toFixed(2)),
        likelyFalsePositive: Boolean(row.likelyFalsePositive),
        priorityRank: 0,
        rationale: String(row.rationale || base.rationale).slice(0, 400),
        provider: 'llm' as const,
        model: opts?.model,
        triagedAt: new Date().toISOString(),
      };
    });

    if (opts?.validate) {
      try {
        const verdict = await provider.completeJson<{ rejectIds: string[] }>([
          {
            role: 'system',
            content:
              'You validate triage. Return JSON {"rejectIds":["id",...]} for findings that are clearly false positives. Fail closed: only list clear FPs.',
          },
          {
            role: 'user',
            content: JSON.stringify({
              findings: candidates.map((c, i) => ({
                id: c.id,
                type: c.type,
                rationale: metas[i].rationale,
                confidence: metas[i].confidence,
              })),
            }),
          },
        ]);
        const reject = new Set(verdict.rejectIds || []);
        metas = metas.map((m, i) => {
          if (!reject.has(candidates[i].id)) return { ...m, provider: 'llm+validator' as const };
          return {
            ...m,
            likelyFalsePositive: true,
            confidence: Math.min(m.confidence, 0.35),
            rationale: `${m.rationale} (validator: likely FP)`,
            provider: 'llm+validator',
          };
        });
      } catch {
        /* validator optional — keep primary LLM scores */
      }
    }

    const order = metas
      .map((m, i) => ({ i, c: m.confidence }))
      .sort((a, b) => b.c - a.c);
    const rankByIndex = new Map(order.map((o, rank) => [o.i, rank + 1]));
    return metas.map((m, i) => ({ ...m, priorityRank: rankByIndex.get(i) || i + 1 }));
  } catch {
    return fallback;
  }
}
