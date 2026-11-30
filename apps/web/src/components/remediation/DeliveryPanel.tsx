'use client';

import { useEffect, useId, useState } from 'react';
import type { ChangeSet, DeliveryResult, SessionView } from '@/lib/remediationApi';
import { FixPullRequestPanel } from './FixPullRequest';

type Props = {
  session: SessionView;
  changeSet: ChangeSet;
  lastDelivery: DeliveryResult | null;
  busy: boolean;
  onDeliver: () => void;
  onDownloadArchive: (deliveryId: string) => void;
  onDownloadFile: (deliveryId: string, path: string) => void;
  onDownloadChangelog: (deliveryId: string) => void;
  onPullRequestChanged?: () => void;
};

/** Stage 5: confirm, then download the fixed files as a separate set with a change-log. */
export function DeliveryPanel({
  session,
  changeSet,
  lastDelivery,
  busy,
  onDeliver,
  onDownloadArchive,
  onDownloadFile,
  onDownloadChangelog,
  onPullRequestChanged,
}: Props) {
  const [confirmed, setConfirmed] = useState(false);
  const headingId = useId();

  // A regenerated fix changes what would be delivered, so confirmation must be given again.
  useEffect(() => {
    setConfirmed(false);
  }, [session.stage, session.counts.regenerated]);

  const delivery = session.delivery;
  const ready = delivery !== null && !delivery.outdated;
  const canDeliver = session.stage === 'proposed' && changeSet.files.length > 0;
  const verified = lastDelivery && delivery && lastDelivery.deliveryId === delivery.id ? lastDelivery.originalsVerified : null;
  const fileCount = changeSet.totals.files;

  return (
    <section className="panel review-panel" aria-labelledby={headingId}>
      <div className="review-section-head">
        <h2 id={headingId} className="h2 review-kicker">
          5 · Deliver fixed files
        </h2>
        <span className="muted">Original files stay untouched. Fixes are delivered as a separate set.</span>
      </div>

      {ready && delivery && (
        <div className="stack-gap">
          <div className="review-banner">
            <div>
              <div className="metric-label">Fixed file set ready</div>
              <div className="review-banner-title">
                {delivery.files.length} changed file{delivery.files.length === 1 ? '' : 's'} plus a change-log
              </div>
              <div className="muted">
                {verified !== null
                  ? `Checked all ${verified} original files: none were modified.`
                  : 'The original files were checked and left unmodified.'}
              </div>
            </div>
            <div className="session-banner-actions">
              <button type="button" className="btn btn-upload" disabled={busy} onClick={() => onDownloadArchive(delivery.id)}>
                Download fixed files
              </button>
              <button type="button" className="ghost-btn" disabled={busy} onClick={() => onDownloadChangelog(delivery.id)}>
                Download change-log
              </button>
            </div>
          </div>
          {session.isGithubProject && (
            <FixPullRequestPanel sessionId={session.id} deliveryId={delivery.id} busy={busy} onChanged={onPullRequestChanged} />
          )}
          <ul className="delivery-files" aria-label="Fixed files">
            {delivery.files.map((p) => (
              <li key={p}>
                <span className="file-path">{p}</span>
                <button
                  type="button"
                  className="ghost-btn"
                  disabled={busy}
                  aria-label={`Download the fixed ${p}`}
                  onClick={() => onDownloadFile(delivery.id, p)}
                >
                  Download
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}

      {delivery?.outdated && (
        <p className="error" role="status">
          A fix was regenerated after the last delivery, so that set is out of date. Create a new fixed file set to
          include it.
        </p>
      )}

      {canDeliver && (
        <div className="approval-gate">
          <div>
            <div className="metric-label">Confirm delivery</div>
            <p>
              This writes copies of the {fileCount} changed file{fileCount === 1 ? '' : 's'} into a new set with a
              change-log. Your original files are not modified.
            </p>
          </div>
          <label className="approval-check">
            <input type="checkbox" checked={confirmed} disabled={busy} onChange={(e) => setConfirmed(e.target.checked)} />
            <span>I reviewed the proposed changes</span>
          </label>
          <button type="button" className="btn btn-upload" disabled={!confirmed || busy} onClick={onDeliver}>
            Create fixed file set
          </button>
        </div>
      )}

      {!canDeliver && !delivery && <p className="muted">No finding has a fix to deliver.</p>}
    </section>
  );
}
