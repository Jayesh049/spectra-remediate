'use client';

type AiMeta = {
  confidence: number;
  likelyFalsePositive: boolean;
  priorityRank: number;
  rationale?: string;
  provider?: string;
};

type Props = {
  ai?: AiMeta | null;
  compact?: boolean;
};

/** Soft AI triage chips — never implies AI invented the finding. */
export function AiConfidenceChips({ ai, compact }: Props) {
  if (!ai || typeof ai.confidence !== 'number') return null;
  const pct = Math.round(ai.confidence * 100);
  return (
    <div className={`ai-chips ${compact ? 'ai-chips-compact' : ''}`}>
      <span className="badge badge-ai" title={ai.rationale || 'AI triage confidence'}>
        AI {pct}%
      </span>
      <span className="badge" title="Priority rank from triage">
        #{ai.priorityRank}
      </span>
      {ai.likelyFalsePositive && (
        <span className="badge badge-alert" title="Triage suggests possible false positive">
          likely FP
        </span>
      )}
      {!compact && ai.provider && <span className="muted ai-provider">{ai.provider}</span>}
    </div>
  );
}
