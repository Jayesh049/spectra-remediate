'use client';

/**
 * The remembered decision a finding matches (04 VERDICT-MEMORY, P2, 22 October 2026).
 *
 * Fetched when the drawer opens. One chip: whose decision, when, and what it said, with the weight.
 * Apply posts the same decision again with the remembered reason and date and the suggestion's id,
 * so it is not counted as a new decision. Disagree writes a counter-signature, and nothing of this
 * shape is suggested again in the project. With the flag off there is nothing to show.
 */
import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { STATUS_LABEL, when, type Status } from '@/lib/security';

export interface Suggestion {
  id: string;
  kind: 'exact' | 'near';
  weight: number;
  adjusts: boolean;
  status: 'confirmed' | 'false_positive' | 'accepted_risk';
  reasonClass: string | null;
  reason: string | null;
  acceptedUntil: string | null;
  decidedAt: string;
  count: number;
  appliedAt: string | null;
  disagreedAt: string | null;
}

export interface AppliedSuggestion {
  id: string;
  status: Status;
  reason: string | null;
  acceptedUntil: string | null;
}

const CLASS_LABEL: Record<string, string> = {
  false_positive: 'not a problem',
  mitigated_elsewhere: 'mitigated elsewhere',
  test_code: 'test code',
  accepted_risk: 'accepted for now',
};

export function VerdictSuggestion({ findingId, status, saving, onApply }: { findingId: string; status: Status; saving: boolean; onApply: (s: AppliedSuggestion) => void }) {
  const [suggestion, setSuggestion] = useState<Suggestion | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState('');

  useEffect(() => {
    let cancelled = false;
    setNote('');
    api<{ enabled: boolean; suggestion: Suggestion | null }>(`/security/findings/${findingId}/suggestion`)
      .then((data) => {
        if (cancelled) return;
        setEnabled(data.enabled);
        setSuggestion(data.suggestion);
      })
      .catch(() => !cancelled && setSuggestion(null));
    return () => {
      cancelled = true;
    };
  }, [findingId, status]);

  if (!enabled || !suggestion) return null;

  const said = suggestion.status === 'confirmed' ? 'confirmed' : CLASS_LABEL[suggestion.reasonClass ?? suggestion.status] ?? STATUS_LABEL[suggestion.status].toLowerCase();
  const same = suggestion.status === status;
  const settled = Boolean(suggestion.appliedAt || suggestion.disagreedAt);

  async function disagree() {
    setBusy(true);
    try {
      await api(`/security/findings/${findingId}/suggestion/disagree`, { method: 'POST', body: '{}' });
      setSuggestion((s) => (s ? { ...s, disagreedAt: new Date().toISOString() } : s));
      setNote('Noted. Nothing of this shape is suggested again in this project.');
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'That did not work.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="notice" data-testid="verdict-suggestion" style={{ margin: 0, display: 'grid', gap: 6 }}>
      <div>
        <span className="chip">Remembered</span>{' '}
        matches your decision of {when(suggestion.decidedAt)}: <strong>{said}</strong>
        {suggestion.reason ? ` (“${suggestion.reason}”)` : ''}
        <span className="muted">
          {' '}
          · {suggestion.kind === 'exact' ? 'the same shape' : 'a near-identical shape'}, weight {suggestion.weight.toFixed(2)}
          {suggestion.count > 1 ? `, decided ${suggestion.count} times` : ''}
          {suggestion.adjusts ? ', moved the priority' : ''}
        </span>
      </div>
      {suggestion.appliedAt && <span className="muted">Applied on {when(suggestion.appliedAt)}.</span>}
      {suggestion.disagreedAt && <span className="muted">You disagreed on {when(suggestion.disagreedAt)}.</span>}
      {!settled && (
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="btn btn-primary btn-small"
            disabled={saving || busy || same}
            onClick={() => onApply({ id: suggestion.id, status: suggestion.status, reason: suggestion.reason, acceptedUntil: suggestion.acceptedUntil })}
            data-testid="verdict-apply"
          >
            {same ? `Already ${STATUS_LABEL[suggestion.status].toLowerCase()}` : `Apply: ${STATUS_LABEL[suggestion.status].toLowerCase()}`}
          </button>
          <button type="button" className="btn btn-small" disabled={saving || busy} onClick={disagree} data-testid="verdict-disagree">
            Disagree
          </button>
        </div>
      )}
      {note && <span className="muted">{note}</span>}
    </div>
  );
}
