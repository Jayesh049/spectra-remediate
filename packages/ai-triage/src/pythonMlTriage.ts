import type { AiFindingMeta, TriageCandidate } from './types';

type PythonScoreRow = {
  id: string;
  confidence: number;
  likelyFalsePositive: boolean;
  priorityRank: number;
  rationale: string;
  provider?: string;
  model?: string;
  algorithm?: string;
  triagedAt?: string;
};

/**
 * Call Python algorithm sidecar (sklearn RF+LR). Fail-closed: returns null on error.
 */
export async function pythonMlTriage(
  candidates: TriageCandidate[],
  opts: { baseUrl: string; timeoutMs?: number }
): Promise<AiFindingMeta[] | null> {
  if (!candidates.length) return [];
  const base = opts.baseUrl.replace(/\/$/, '');
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs ?? 8000);
  try {
    const res = await fetch(`${base}/v1/score`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        findings: candidates.map((c) => ({
          id: c.id,
          type: c.type,
          severity: c.severity,
          title: c.title,
          description: c.description,
          file: c.file,
          line: c.line,
          source: c.source,
          snippet: c.snippet,
        })),
      }),
      signal: ctrl.signal,
    });
    if (!res.ok) return null;
    const data = (await res.json()) as { scores?: PythonScoreRow[] };
    const byId = new Map((data.scores || []).map((s) => [s.id, s]));
    return candidates.map((c, i) => {
      const s = byId.get(c.id);
      if (!s) {
        return {
          confidence: 0.5,
          likelyFalsePositive: false,
          priorityRank: i + 1,
          rationale: 'Python ML returned no row; soft default',
          provider: 'python-ml' as const,
          triagedAt: new Date().toISOString(),
        };
      }
      return {
        confidence: Number(s.confidence),
        likelyFalsePositive: Boolean(s.likelyFalsePositive),
        priorityRank: Number(s.priorityRank) || i + 1,
        rationale: String(s.rationale || 'Python ML advisory score'),
        provider: 'python-ml' as const,
        model: s.model || s.algorithm,
        triagedAt: s.triagedAt || new Date().toISOString(),
      };
    });
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
