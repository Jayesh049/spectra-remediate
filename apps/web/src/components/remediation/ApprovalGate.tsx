'use client';

import { useId, useState } from 'react';
import type { SessionView } from '@/lib/remediationApi';

type Props = {
  session: SessionView;
  busy: boolean;
  onApprove: () => void;
};

/** Human-in-the-loop gate: fixes are generated only after an explicit approval. */
export function ApprovalGate({ session, busy, onApprove }: Props) {
  const [reviewed, setReviewed] = useState(false);
  const headingId = useId();
  const n = session.counts.findings;

  if (session.stage === 'approved') {
    return (
      <div className="approval-gate" role="group" aria-labelledby={headingId}>
        <div>
          <div id={headingId} className="metric-label">
            3 · Generate fixes
          </div>
          <p>
            Approved{session.approvedBy ? ` by ${session.approvedBy}` : ''}. Fix generation did not finish, so it can
            be started again.
          </p>
        </div>
        <button type="button" className="btn btn-upload" disabled={busy} onClick={onApprove}>
          Generate fixes
        </button>
      </div>
    );
  }

  if (session.stage !== 'analyzed' || n === 0) return null;

  return (
    <div className="approval-gate" role="group" aria-labelledby={headingId}>
      <div>
        <div id={headingId} className="metric-label">
          3 · Approve fix generation
        </div>
        <p>
          Fixes are only generated after you approve. Every change is shown to you as a preview first, and nothing is
          applied to your files.
        </p>
      </div>
      <label className="approval-check">
        <input type="checkbox" checked={reviewed} disabled={busy} onChange={(e) => setReviewed(e.target.checked)} />
        <span>
          I have reviewed these {n} finding{n === 1 ? '' : 's'}
        </span>
      </label>
      <button type="button" className="btn btn-upload" disabled={!reviewed || busy} onClick={onApprove}>
        Approve &amp; generate fixes
      </button>
    </div>
  );
}
