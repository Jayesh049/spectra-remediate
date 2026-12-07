'use client';

/**
 * Advice-only triage (WP-2.5). Never changes finding status from this panel.
 */

import { useCallback, useEffect, useState } from 'react';
import { api } from '@/lib/api';

interface TriageSuggestion {
  id: string;
  verdict: string;
  confidence: number;
  rationale: string;
  humanFeedback: 'agree' | 'disagree' | null;
  createdAt: string;
}

export function TriagePanel({ findingId }: { findingId: string }) {
  const [suggestion, setSuggestion] = useState<TriageSuggestion | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    api<{ suggestion: TriageSuggestion | null }>(`/security/findings/${encodeURIComponent(findingId)}/triage`)
      .then((r) => {
        setSuggestion(r.suggestion);
        setError('');
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Could not load triage'));
  }, [findingId]);

  useEffect(() => {
    load();
  }, [load]);

  async function requestTriage() {
    setBusy(true);
    try {
      const r = await api<{ suggestion: TriageSuggestion }>(
        `/security/findings/${encodeURIComponent(findingId)}/triage`,
        { method: 'POST', body: '{}' },
      );
      setSuggestion(r.suggestion);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Triage failed');
    } finally {
      setBusy(false);
    }
  }

  async function feedback(kind: 'agree' | 'disagree') {
    if (!suggestion) return;
    setBusy(true);
    try {
      const r = await api<{ suggestion: TriageSuggestion }>(
        `/security/findings/${encodeURIComponent(findingId)}/triage/feedback`,
        { method: 'POST', body: JSON.stringify({ suggestionId: suggestion.id, feedback: kind }) },
      );
      setSuggestion(r.suggestion);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Feedback failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack-gap" data-testid="triage-panel">
      <p className="muted" style={{ margin: 0 }}>
        Advice only — agreeing never changes the finding status. A human still decides.
      </p>
      {error && <div className="error">{error}</div>}
      {!suggestion ? (
        <button type="button" className="btn btn--primary btn-small" disabled={busy} onClick={requestTriage} data-testid="triage-ask">
          Ask triage
        </button>
      ) : (
        <>
          <div className="meta-list">
            <div className="meta-row">
              <span>Verdict</span>
              <span className="pill" data-testid="triage-verdict">
                {suggestion.verdict.replace(/_/g, ' ')}
              </span>
            </div>
            <div className="meta-row">
              <span>Confidence</span>
              <span>{Math.round(suggestion.confidence * 100)}%</span>
            </div>
            <div className="meta-row">
              <span>Rationale</span>
              <span>{suggestion.rationale}</span>
            </div>
            {suggestion.humanFeedback && (
              <div className="meta-row">
                <span>Your feedback</span>
                <span>{suggestion.humanFeedback}</span>
              </div>
            )}
          </div>
          <div className="row" style={{ gap: 8 }}>
            <button
              type="button"
              className="btn btn--primary btn-small"
              disabled={busy || !!suggestion.humanFeedback}
              onClick={() => feedback('agree')}
              data-testid="triage-agree"
            >
              Agree
            </button>
            <button
              type="button"
              className="ghost-btn btn-small"
              disabled={busy || !!suggestion.humanFeedback}
              onClick={() => feedback('disagree')}
              data-testid="triage-disagree"
            >
              Disagree
            </button>
            <button type="button" className="ghost-btn btn-small" disabled={busy} onClick={requestTriage}>
              Re-ask
            </button>
          </div>
        </>
      )}
    </div>
  );
}
