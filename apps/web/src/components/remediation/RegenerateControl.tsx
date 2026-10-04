'use client';

import { useId, useState } from 'react';
import type { RegenerateResult } from '@/lib/remediationApi';

type Props = {
  findingId: string;
  alternativesLeft: number;
  busy: boolean;
  disabled: boolean;
  result?: RegenerateResult;
  onRegenerate: (findingId: string, feedback: string) => void;
};

/** Stage 6: ask for an alternative fix for this one finding, optionally saying what should change. */
export function RegenerateControl({ findingId, alternativesLeft, busy, disabled, result, onRegenerate }: Props) {
  const [showFeedback, setShowFeedback] = useState(false);
  const [feedback, setFeedback] = useState('');
  const feedbackId = useId();
  const statusId = useId();
  const none = alternativesLeft === 0;

  return (
    <div className="regen">
      <div className="upload-actions">
        <button
          type="button"
          className="ghost-btn"
          disabled={disabled || busy || none}
          aria-describedby={statusId}
          onClick={() => onRegenerate(findingId, showFeedback ? feedback : '')}
        >
          {busy ? 'Regenerating…' : 'Regenerate'}
        </button>
        {!none && (
          <button
            type="button"
            className="linkish"
            aria-expanded={showFeedback}
            aria-controls={feedbackId}
            onClick={() => setShowFeedback((v) => !v)}
          >
            {showFeedback ? 'Hide feedback' : 'Add feedback'}
          </button>
        )}
        <span id={statusId} className="muted regen-left">
          {none
            ? 'No other safe alternative is left'
            : `${alternativesLeft} alternative${alternativesLeft === 1 ? '' : 's'} available`}
        </span>
      </div>

      {showFeedback && !none && (
        <label className="upload-field regen-feedback">
          <span className="upload-label">What should be different? (optional)</span>
          <textarea
            id={feedbackId}
            className="textarea"
            rows={2}
            maxLength={500}
            value={feedback}
            placeholder="e.g. don't add a helper function, or keep the HTML formatting"
            onChange={(e) => setFeedback(e.target.value)}
          />
        </label>
      )}

      {result && (
        <p className={result.exhausted ? 'error' : 'muted'} role="status">
          {result.exhausted
            ? result.reason
            : `A new fix was generated for this finding only.${
                result.understood.length ? ` Understood: ${result.understood.join('; ')}.` : ''
              }`}
        </p>
      )}
    </div>
  );
}
